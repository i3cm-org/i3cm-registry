#!/usr/bin/env python3
"""Tests of tools/tufrepo.py without network and with throwaway keys (never a key of the list).

    python -I -m unittest discover -s tools -p 'test_*.py'

Each test builds a small list in a temporary directory and calls the tool as the workflows do.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

TOOL = Path(__file__).resolve().parent / "tufrepo.py"
ENTRIES = Path(__file__).resolve().parent.parent / "entries"


def key(seed: int) -> tuple[str, str]:
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    return pem, k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


ROOT, TARGETS, SNAPSHOT, TIMESTAMP = (key(n) for n in range(101, 105))
ROOT_KEYS = {"TUF_ROOT_KEY": ROOT[0]}
OTHER_KEYS = {"TUF_TARGETS_KEY": TARGETS[0], "TUF_SNAPSHOT_KEY": SNAPSHOT[0], "TUF_TIMESTAMP_KEY": TIMESTAMP[0]}
DIGEST = "sha256:" + "ab" * 32


def image(name="ghcr.io/i3cm-org/i3cm-drone", version="0.2.0", roles=("drone", "runner"), source="own", **kw):
    e = {"format": 1, "kind": "image", "name": name, "version": version, "digest": DIGEST, "roles": list(roles),
         "source": source, "cosignKey": "cosign-1" if source == "own" else None, "withdrawn": False}
    e.update(kw)
    return e


def module(name="example", version="0.6.0", **kw):
    ref = {"url": "https://example.invalid/p", "sha256": "cd" * 32, "length": 10}
    e = {"format": 1, "kind": "module", "name": name, "version": version, "package": ref, "sig": dict(ref),
         "withdrawn": False}
    e.update(kw)
    return e


def release(serial=1, **kw):
    imgs = {r: {"name": "ghcr.io/i3cm-org/i3cm-base", "version": "0.12.0"} for r in ("kernel", "proxy")}
    imgs["db"] = {"name": "docker.io/library/postgres", "version": "17.2"}
    imgs.update({r: {"name": "ghcr.io/i3cm-org/i3cm-drone", "version": "0.2.0"} for r in ("drone", "runner")})
    e = {"format": 2, "kind": "release", "set": "base", "serial": serial, "start": {"min": "0.1.0", "max": "0.1.99"},
         "images": imgs, "kernel": {"features": ["ui-in-kernel"]}, "withdrawn": False}
    e.update(kw)
    return e


BASE_SET = {
    "images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json": image(),
    "images/ghcr.io/i3cm-org/i3cm-base/0.12.0.json": image("ghcr.io/i3cm-org/i3cm-base", "0.12.0",
                                                            ("kernel", "proxy")),
    "images/docker.io/library/postgres/17.2.json": image("docker.io/library/postgres", "17.2", ("db",), "foreign"),
    "releases/base.json": release(),
}


class List:
    """A list in a temporary directory: entries/, the branch tuf/, and a config."""

    def __init__(self, d: Path):
        self.d = d
        self.entries = d / "entries"
        self.repo = d / "tuf"
        shutil.copytree(ENTRIES, self.entries)
        cfg = json.loads((ENTRIES.parent / "tuf-config.json").read_text())
        cfg["keys"] = {"root": [ROOT[1]], "targets": [TARGETS[1]], "snapshot": [SNAPSHOT[1]],
                       "timestamp": [TIMESTAMP[1]]}
        self.config = d / "tuf-config.json"
        self.config.write_text(json.dumps(cfg))
        self.now = "2026-12-07T12:00:00Z"

    def put(self, rel: str, obj) -> None:
        p = self.entries / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(obj if isinstance(obj, str) else json.dumps(obj, indent=1) + "\n")

    def drop(self, rel: str) -> None:
        (self.entries / rel).unlink()

    def tool(self, *args, keys=None, path=None, output=None):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("TUF_", "GITHUB_"))}
        env.update(keys or {})
        env["TUFREPO_NOW"] = self.now
        if path is not None:
            env["PATH"] = path
        if output is not None:
            env["GITHUB_OUTPUT"] = str(output)
        return subprocess.run([sys.executable, "-I", str(TOOL), *args], env=env, capture_output=True, text=True)

    def ok(self, *args, **kw):
        r = self.tool(*args, **kw)
        if r.returncode != 0:
            raise AssertionError(f"{args[0]} failed: {r.stderr}{r.stdout}")
        return r.stdout

    def refused(self, *args, **kw) -> str:
        r = self.tool(*args, **kw)
        if r.returncode == 0:
            raise AssertionError(f"{args[0]} accepted, must refuse: {r.stdout}")
        return r.stderr

    def first_state(self):
        self.ok("root", "--repo", str(self.repo), "--config", str(self.config), keys=ROOT_KEYS)
        self.ok("resign", "--repo", str(self.repo), "--entries", str(self.entries), "--config", str(self.config),
                "--offline", keys=OTHER_KEYS)

    def publish(self):
        self.ok("publish", "--repo", str(self.repo), "--entries", str(self.entries), "--config", str(self.config),
                "--offline", keys=OTHER_KEYS)
        self.ok("verify", "--repo", str(self.repo))

    def check(self):
        return self.ok("check", "--entries", str(self.entries), "--repo", str(self.repo), "--offline")

    def check_refused(self) -> str:
        return self.refused("check", "--entries", str(self.entries), "--repo", str(self.repo), "--offline")


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.l = List(Path(self.tmp.name))

    def tearDown(self):
        self.tmp.cleanup()

    def published_base(self):
        self.l.first_state()
        for rel, obj in BASE_SET.items():
            self.l.put(rel, obj)
        self.l.publish()


class PublishedTargetsDoNotChange(Base):
    def test_changed_digest_is_refused(self):
        self.published_base()
        self.l.put("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image(digest="sha256:" + "ef" * 32))
        self.assertIn("does not change", self.l.check_refused())

    def test_changed_package_is_refused(self):
        self.published_base()
        self.l.put("modules/example/0.6.0.json", module())
        self.l.publish()
        self.l.put("modules/example/0.6.0.json", module(requires=["base"]))
        self.assertIn("does not change", self.l.check_refused())

    def test_withdrawing_is_allowed_and_not_undone(self):
        self.published_base()
        self.l.put("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image(withdrawn=True))
        self.l.put("releases/base.json", release(2, withdrawn=True))
        self.l.check()
        self.l.publish()
        self.l.put("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image())
        self.l.put("releases/base.json", release(3))
        self.assertIn("not brought back", self.l.check_refused())

    def test_removed_target_comes_back_only_unchanged(self):
        self.published_base()
        self.l.drop("releases/base.json")
        self.l.drop("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json")
        self.l.publish()
        self.l.put("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image(roles=("drone",)))
        self.assertIn("does not change", self.l.check_refused())
        self.l.put("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image())
        self.l.check()

    def test_serial_over_all_published_states(self):
        self.published_base()
        self.l.put("releases/base.json", release(1, kernel={"features": ["ui-in-kernel", "events"]}))
        self.assertIn("serial must rise", self.l.check_refused())
        self.l.put("releases/base.json", release(2, kernel={"features": ["ui-in-kernel", "events"]}))
        self.l.publish()
        self.l.drop("releases/base.json")
        self.l.publish()
        self.l.put("releases/base.json", release(1))
        self.assertIn("below the published 2", self.l.check_refused())
        self.l.put("releases/other.json", release(2, set="other"))
        self.l.put("releases/base.json", release(3))
        self.assertIn("above 2", self.l.check_refused())


class EntriesAsTheProxyReadsThem(Base):
    def refused(self, rel, obj, why):
        self.l.put(rel, obj)
        self.assertIn(why, self.l.refused("check", "--entries", str(self.l.entries), "--offline"))
        self.l.drop(rel)

    def test_start_is_own_with_cosign(self):
        self.refused("images/ghcr.io/i3cm-org/i3cm-start/0.1.0.json",
                     image("ghcr.io/i3cm-org/i3cm-start", "0.1.0", ("start",), "foreign"), "is own and signed")

    def test_image_bytes_not_by_hand(self):
        self.refused("images/ghcr.io/i3cm-org/i3cm-drone/0.2.0.json", image(imageBytes={"linux/amd64": 1}),
                     "imageBytes")

    def test_canonical_image_names(self):
        for name in ("index.docker.io/library/postgres", "docker.io/postgres", "ghcr.io:443/i3cm-org/x",
                     "ghcr.io/i3cm-org/a--b", "ghcr.io/" + "a" * 250, "Ghcr.io/x", "ghcr/x"):
            self.refused(f"images/{name}/1.0.json", image(name, "1.0"), "canonical")

    def test_bounds_of_the_proxy(self):
        r = "releases/base.json"
        for rel, obj in BASE_SET.items():
            if rel != r:
                self.l.put(rel, obj)
        self.refused(r, release(2**64), "serial")
        self.refused(r, release(kernel={"features": ["ui-in-kernel"] + [f"f{i}" for i in range(64)]}), "more than 64")
        self.refused(r, release(format=True), "format")
        self.refused(r, release(start={"min": "18446744073709551616.0.0", "max": "18446744073709551617.0.0"}),
                     "start.min")
        self.refused(r, release(start={"min": 1, "max": "0.1.0"}), "start.min")
        imgs = release()["images"]
        imgs["db"] = {"name": "docker.io/library/postgres", "version": 17}
        self.refused(r, release(images=imgs), "strings")
        self.refused(r, '{"format":2,"kind":"release","set":"base\\ud800"}', "surrogate")
        self.refused("modules/example/0.6.0.json", module(package={"url": "https://x.invalid/p", "sha256": "cd" * 32,
                                                                  "length": 2**30 + 1}), "length")
        self.refused("images/docker.io/library/x/1.json", image("docker.io/library/x", "1", ("db",), "mirror",
                                                                origin=5), "origin")

    def test_reserved(self):
        self.refused("modules/other/1.0.json", module("other", "1.0"), "no prefix")
        good = json.loads((ENTRIES / "reserved.json").read_text())
        for field, bad in (("shortNames", "Org"), ("shortNames", "x"), ("modulePrefixes", "-x"),
                           ("modulePrefixes", "base")):
            r = json.loads(json.dumps(good))
            r[field].append(bad)
            self.l.put("reserved.json", r)
            self.assertNotEqual(self.l.tool("check", "--entries", str(self.l.entries), "--offline").returncode, 0,
                                f"{field} {bad}")
        self.l.put("reserved.json", good)

    def test_cosign_key_is_p256(self):
        from cryptography.hazmat.primitives.asymmetric import rsa
        pem = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
            ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo).decode()
        self.refused("keys/cosign-9.pub", pem, "P-256")


class Workflows(Base):
    def test_root_and_resign_keep_the_keys_apart(self):
        self.assertIn("root keys only", self.l.refused("root", "--repo", str(self.l.repo), "--config",
                                                       str(self.l.config), keys=dict(ROOT_KEYS, **OTHER_KEYS)))
        self.assertIn("root 1: expires", self.l.ok("plan", "--repo", str(self.l.repo), "--config", str(self.l.config)))
        self.l.ok("root", "--repo", str(self.l.repo), "--config", str(self.l.config), keys=ROOT_KEYS)
        self.assertIn("unchanged", self.l.ok("plan", "--repo", str(self.l.repo), "--config", str(self.l.config)))
        self.assertIn("stays in the root job", self.l.refused(
            "resign", "--repo", str(self.l.repo), "--entries", str(self.l.entries), "--config", str(self.l.config),
            "--offline", keys=dict(ROOT_KEYS, **OTHER_KEYS)))
        self.l.ok("resign", "--repo", str(self.l.repo), "--entries", str(self.l.entries), "--config",
                  str(self.l.config), "--offline", keys=OTHER_KEYS)
        self.l.ok("verify", "--repo", str(self.l.repo))
        # a second root, then the rest signed again under it
        out = self.l.d / "out"
        self.l.ok("root", "--repo", str(self.l.repo), "--config", str(self.l.config), keys=ROOT_KEYS, output=out)
        self.assertIn("name=2.root.json", out.read_text())
        self.l.ok("resign", "--repo", str(self.l.repo), "--entries", str(self.l.entries), "--config",
                  str(self.l.config), "--offline", keys=OTHER_KEYS)
        self.l.ok("verify", "--repo", str(self.l.repo))

    def test_pending(self):
        self.l.first_state()
        args = ("pending", "--entries", str(self.l.entries), "--repo", str(self.l.repo))
        self.assertIn("pending=false", self.l.ok(*args))
        for rel, obj in BASE_SET.items():
            self.l.put(rel, obj)
        self.assertIn("pending=true", self.l.ok(*args))
        self.l.publish()
        self.assertIn("pending=false", self.l.ok(*args))
        self.l.put("releases/base.json", release(1, withdrawn="no"))
        self.assertIn("pending=true", self.l.ok(*args))  # invalid entries count as pending

    def test_root_notices(self):
        self.l.first_state()
        out = self.l.d / "out"
        for now, notices in (("2027-06-01T00:00:00Z", ""), ("2027-09-20T00:00:00Z", "90"),
                             ("2027-11-01T00:00:00Z", "90 60")):
            self.l.now = now
            out.write_text("")
            self.l.ok("timestamp", "--repo", str(self.l.repo), "--config", str(self.l.config), keys=OTHER_KEYS,
                      output=out)
            self.assertIn(f"root-notices={notices}\n", out.read_text(), now)

    def test_missing_skopeo_is_an_error(self):
        self.l.put("images/docker.io/library/postgres/17.2.json", BASE_SET["images/docker.io/library/postgres/17.2.json"])
        empty = self.l.d / "bin"
        empty.mkdir()
        err = self.l.refused("check", "--entries", str(self.l.entries), path=str(empty))
        self.assertIn("skopeo is not installed", err)

    def test_expired_list_warns_on_verify(self):
        # made long ago: python-tuf checks the expiry against the real clock
        self.l.now = "2020-01-01T00:00:00Z"
        self.l.first_state()
        self.assertIn("expired", self.l.refused("verify", "--repo", str(self.l.repo)).lower())
        self.assertIn("has expired", self.l.ok("verify", "--repo", str(self.l.repo), "--allow-expired"))

if __name__ == "__main__":
    unittest.main()
