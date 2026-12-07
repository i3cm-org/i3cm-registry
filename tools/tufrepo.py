#!/usr/bin/env python3
"""Signs the list of i3cm-org: TUF metadata on the branch `tuf`, made with python-tuf.

The three workflows call this tool and nothing else signs:

    tufrepo.py root      --repo <tuf checkout> --entries entries --config tuf-config.json
    tufrepo.py publish   --repo <tuf checkout> --entries entries --config tuf-config.json
    tufrepo.py timestamp --repo <tuf checkout> --config tuf-config.json
    tufrepo.py check     --entries entries [--repo <tuf checkout>]      (no keys; for pull requests)
    tufrepo.py verify    --repo <tuf checkout>                           (no keys)

Private keys come only from the environment (TUF_ROOT_KEY, TUF_ROOT_KEY_NEXT, TUF_TARGETS_KEY,
TUF_SNAPSHOT_KEY, TUF_TIMESTAMP_KEY), are never printed, and must match a public key named in
tuf-config.json. Accepted forms: PEM (PKCS#8, unencrypted), 64 hex digits (seed), 128 hex digits
(seed and public key), or the same 32/64 bytes in base64.

Layout of the branch `tuf` (consistent_snapshot):

    metadata/<n>.root.json  metadata/<n>.targets.json  metadata/<n>.snapshot.json  metadata/timestamp.json
    targets/<dir>/<sha256>.<name>

Network checks (cosign signature of own images, packages and their signatures, image sizes)
run unless --offline is given; the test repositories of i3cm-start use --offline.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from securesystemslib.signer import CryptoSigner, SSlibKey
from tuf.api.metadata import (
    Metadata,
    MetaFile,
    Role,
    Root,
    Snapshot,
    TargetFile,
    Targets,
    Timestamp,
)
from tuf.api.serialization.json import JSONSerializer

ROLES = ("root", "targets", "snapshot", "timestamp")
ENV = {
    "root": "TUF_ROOT_KEY",
    "targets": "TUF_TARGETS_KEY",
    "snapshot": "TUF_SNAPSHOT_KEY",
    "timestamp": "TUF_TIMESTAMP_KEY",
}
MAX_TARGET = 1024 * 1024
SPEC_VERSION = "1.0.31"


class Fail(Exception):
    pass


def fail(msg: str) -> None:
    raise Fail(msg)


# ---------------------------------------------------------------- time


def now() -> dt.datetime:
    # TUFREPO_NOW (YYYY-MM-DDTHH:MM:SSZ) fixes the clock; only the test repositories set it.
    fixed = os.environ.get("TUFREPO_NOW")
    if fixed:
        return dt.datetime.strptime(fixed, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def expiry(days: int) -> dt.datetime:
    return now() + dt.timedelta(days=days)


# ---------------------------------------------------------------- keys


def public_key(hex_pub: str) -> SSlibKey:
    if not re.fullmatch(r"[0-9a-f]{64}", hex_pub):
        fail(f"public key {hex_pub!r} is not 64 lowercase hex digits")
    return SSlibKey.from_crypto(Ed25519PublicKey.from_public_bytes(bytes.fromhex(hex_pub)), scheme="ed25519")


def _private_from_text(text: str) -> Ed25519PrivateKey:
    text = text.strip()
    if "-----BEGIN" in text:
        try:
            k = serialization.load_pem_private_key(text.encode(), password=None)
        except Exception:
            fail("a key in PEM form could not be read (encrypted, or not PKCS#8)")
        if not isinstance(k, Ed25519PrivateKey):
            fail("a key in PEM form is not ed25519")
        return k
    raw = None
    if re.fullmatch(r"[0-9a-fA-F]{64}|[0-9a-fA-F]{128}", text):
        raw = bytes.fromhex(text)
    else:
        try:
            raw = base64.b64decode(text, validate=True)
        except binascii.Error:
            raw = None
    if raw is None or len(raw) not in (32, 64):
        fail("a key is neither PEM nor 32/64 bytes in hex or base64")
    k = Ed25519PrivateKey.from_private_bytes(raw[:32])
    if len(raw) == 64:
        pub = k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        if pub != raw[32:]:
            fail("a 64-byte key does not carry its own public key")
    return k


def signer_from_env(var: str, allowed: set[str], required: bool = True) -> CryptoSigner | None:
    """A signer from the private key in `var`, if its public key is one of `allowed` (hex)."""
    text = os.environ.get(var, "")
    if not text.strip():
        if required:
            fail(f"{var} is not set")
        return None
    priv = _private_from_text(text)
    pub_hex = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
    if pub_hex not in allowed:
        fail(f"{var} belongs to public key {pub_hex}, which tuf-config.json does not name for this role")
    return CryptoSigner(priv, public_key(pub_hex))


# ---------------------------------------------------------------- config


def load_config(path: Path) -> dict:
    c = json.loads(path.read_text())
    for r in ROLES:
        keys = c["keys"][r]
        if not keys or len(set(keys)) != len(keys):
            fail(f"tuf-config.json: role {r} needs distinct keys")
        for k in keys:
            public_key(k)
        t = c["thresholds"][r]
        if not isinstance(t, int) or not 1 <= t <= len(keys):
            fail(f"tuf-config.json: threshold of {r} must be 1..{len(keys)}")
        if not isinstance(c["expires_days"][r], int) or c["expires_days"][r] < 1:
            fail(f"tuf-config.json: expires_days of {r}")
    return c


# ---------------------------------------------------------------- repository on disk


class Repo:
    def __init__(self, path: Path):
        self.path = path
        self.meta = path / "metadata"
        self.targets_dir = path / "targets"

    def root_versions(self) -> list[int]:
        out = []
        if self.meta.is_dir():
            for p in self.meta.iterdir():
                m = re.fullmatch(r"([1-9][0-9]*)\.root\.json", p.name)
                if m:
                    out.append(int(m.group(1)))
        out.sort()
        if out and out != list(range(1, len(out) + 1)):
            fail(f"root versions are not 1..n: {out}")
        return out

    def load(self, name: str) -> Metadata:
        return Metadata.from_file(str(self.meta / name))

    def root(self) -> Metadata[Root] | None:
        vs = self.root_versions()
        return self.load(f"{vs[-1]}.root.json") if vs else None

    def timestamp(self) -> Metadata[Timestamp] | None:
        p = self.meta / "timestamp.json"
        return self.load("timestamp.json") if p.exists() else None

    def snapshot(self) -> Metadata[Snapshot] | None:
        ts = self.timestamp()
        if ts is None:
            return None
        return self.load(f"{ts.signed.snapshot_meta.version}.snapshot.json")

    def targets(self) -> Metadata[Targets] | None:
        snap = self.snapshot()
        if snap is None:
            return None
        return self.load(f"{snap.signed.meta['targets.json'].version}.targets.json")

    def target_bytes(self, path: str, tf: TargetFile) -> bytes:
        d, _, base = path.rpartition("/")
        p = self.targets_dir / d / f"{tf.hashes['sha256']}.{base}" if d else self.targets_dir / f"{tf.hashes['sha256']}.{base}"
        b = p.read_bytes()
        if hashlib.sha256(b).hexdigest() != tf.hashes["sha256"] or len(b) != tf.length:
            fail(f"published target {path} does not match its metadata")
        return b

    def write_meta(self, name: str, md: Metadata) -> None:
        self.meta.mkdir(parents=True, exist_ok=True)
        data = md.to_bytes(JSONSerializer(compact=False))
        (self.meta / name).write_bytes(data + b"\n" if not data.endswith(b"\n") else data)

    def write_target(self, path: str, data: bytes) -> None:
        sha = hashlib.sha256(data).hexdigest()
        d, _, base = path.rpartition("/")
        out = (self.targets_dir / d) if d else self.targets_dir
        out.mkdir(parents=True, exist_ok=True)
        (out / f"{sha}.{base}").write_bytes(data)


def sign(md: Metadata, signers: list[CryptoSigner]) -> None:
    md.signatures.clear()
    for s in signers:
        md.sign(s, append=True)


def build_root(cfg: dict, version: int) -> Metadata[Root]:
    root = Root(version=version, spec_version=SPEC_VERSION, expires=expiry(cfg["expires_days"]["root"]),
                consistent_snapshot=True)
    for r in ROLES:
        root.roles[r] = Role([], cfg["thresholds"][r])
        for k in cfg["keys"][r]:
            root.add_key(public_key(k), r)
    return Metadata(root)


def role_signers(cfg: dict, role: str) -> list[CryptoSigner]:
    s = signer_from_env(ENV[role], set(cfg["keys"][role]))
    if cfg["thresholds"][role] > 1:
        fail(f"role {role}: thresholds above 1 need more than one key in the environment (not supported yet)")
    return [s]


def verify_role(root: Root, role: str, md: Metadata) -> None:
    root_md = Metadata(root)
    root_md.verify_delegate(role, md)


# ---------------------------------------------------------------- entries


def strict_json(data: bytes, where: str):
    def pairs(items):
        d = {}
        for k, v in items:
            if k in d:
                fail(f"{where}: duplicate key {k!r}")
            d[k] = v
        return d

    def no_float(x):
        fail(f"{where}: floating point number {x}")

    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        fail(f"{where}: not UTF-8")
    try:
        return json.loads(text, object_pairs_hook=pairs, parse_float=no_float,
                          parse_constant=lambda c: fail(f"{where}: {c}"))
    except json.JSONDecodeError as e:
        fail(f"{where}: invalid JSON: {e}")


SEG = re.compile(r"[A-Za-z0-9._@:-]+")
VERSION = re.compile(r"[0-9][0-9A-Za-z.+-]{0,63}")
SEMVER = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-((?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
SET_NAME = re.compile(r"[a-z0-9][a-z0-9.-]{0,63}")
HEX64 = re.compile(r"[0-9a-f]{64}")
IMAGE_NAME = re.compile(r"[a-z0-9.-]+(?::[0-9]+)?(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*)+")
ROLE_NAMES = {"kernel", "kernel-cli", "pkg", "db", "db-cli", "drone", "secret", "relay", "egress",
              "proxy", "ui", "runner", "assets", "start"}
RELEASE_IMAGE_KEYS = {"db", "kernel", "proxy", "drone", "runner", "ui", "egress"}


def semver_key(v: str):
    m = SEMVER.fullmatch(v)
    if not m:
        return None
    pre = m.group(4)
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if pre is None:
        return (core, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (core, 0, ids)


def exact_fields(obj, where: str, required: set[str], optional: set[str]) -> None:
    if not isinstance(obj, dict):
        fail(f"{where}: not an object")
    missing = required - obj.keys()
    unknown = obj.keys() - required - optional
    if missing:
        fail(f"{where}: missing {sorted(missing)}")
    if unknown:
        fail(f"{where}: unknown fields {sorted(unknown)}")


def is_str_list(x) -> bool:
    return isinstance(x, list) and all(isinstance(i, str) for i in x)


def check_ref(r, where: str) -> None:
    exact_fields(r, where, {"url", "sha256", "length"}, set())
    if not isinstance(r["url"], str) or not r["url"].startswith("https://"):
        fail(f"{where}.url must be an https address")
    if not isinstance(r["sha256"], str) or not HEX64.fullmatch(r["sha256"]):
        fail(f"{where}.sha256 is not 64 lowercase hex digits")
    if not isinstance(r["length"], int) or isinstance(r["length"], bool) or r["length"] <= 0:
        fail(f"{where}.length must be a positive integer")


def read_entries(entries: Path) -> dict[str, bytes]:
    out = {}
    for p in sorted(entries.rglob("*")):
        if p.is_symlink():
            fail(f"{p}: links are not allowed")
        if p.is_dir():
            continue
        rel = p.relative_to(entries).as_posix()
        if len(rel) > 512 or not all(SEG.fullmatch(s) and s not in (".", "..") for s in rel.split("/")):
            fail(f"entries/{rel}: invalid target path")
        data = p.read_bytes()
        if len(data) > MAX_TARGET:
            fail(f"entries/{rel}: larger than 1 MiB")
        out[rel] = data
    return out


def check_entries(files: dict[str, bytes]) -> dict[str, dict]:
    """Checks every entry by itself and all of them together. Returns the parsed JSON entries."""
    parsed: dict[str, dict] = {}
    cosign_keys, wasm_keys = set(), set()
    for rel, data in files.items():
        where = f"entries/{rel}"
        m = re.fullmatch(r"keys/(cosign|wasm)-([1-9][0-9]*)\.pub", rel)
        if m:
            text = data.decode("utf-8", "replace")
            if m.group(1) == "cosign":
                if not (text.startswith("-----BEGIN PUBLIC KEY-----\n") and text.rstrip().endswith("-----END PUBLIC KEY-----")):
                    fail(f"{where}: not a PEM public key")
                serialization.load_pem_public_key(data)
                cosign_keys.add(f"cosign-{m.group(2)}")
            else:
                if not re.fullmatch(r"[0-9a-f]{64}\n", text):
                    fail(f"{where}: must be 64 lowercase hex digits and a newline")
                wasm_keys.add(f"wasm-{m.group(2)}")
            continue
        if rel.startswith("keys/"):
            fail(f"{where}: keys/ holds only cosign-<n>.pub and wasm-<n>.pub")
        if not rel.endswith(".json"):
            fail(f"{where}: not a known kind of target")
        obj = strict_json(data, where)
        parsed[rel] = obj
        if rel == "reserved.json":
            exact_fields(obj, where, {"format", "kind", "shortNames", "modulePrefixes"}, set())
            if obj["format"] != 1 or obj["kind"] != "reserved":
                fail(f"{where}: format must be 1 and kind \"reserved\"")
            if not is_str_list(obj["shortNames"]) or not is_str_list(obj["modulePrefixes"]):
                fail(f"{where}: shortNames and modulePrefixes are lists of strings")
            continue
        m = re.fullmatch(r"releases/([^/]+)\.json", rel)
        if m:
            check_release(obj, m.group(1), where)
            continue
        m = re.fullmatch(r"(images|modules|workers)/(.+)/([^/]+)\.json", rel)
        if not m:
            fail(f"{where}: only images/, modules/, workers/, releases/, keys/ and reserved.json are targets")
        kind, name, version = m.groups()
        if not VERSION.fullmatch(version):
            fail(f"{where}: invalid version in the path")
        if kind == "images":
            check_image(obj, name, version, where)
        else:
            if "/" in name:
                fail(f"{where}: a package name has no /")
            exact_fields(obj, where, {"format", "kind", "name", "version", "package", "sig", "withdrawn"},
                         {"requires", "summary"} if kind == "modules" else {"requires"})
            if obj["format"] != 1 or obj["kind"] != kind[:-1]:
                fail(f"{where}: format must be 1 and kind \"{kind[:-1]}\"")
            if obj["name"] != name or obj["version"] != version:
                fail(f"{where}: name or version does not match the path")
            check_ref(obj["package"], f"{where}: package")
            check_ref(obj["sig"], f"{where}: sig")
            if not isinstance(obj["withdrawn"], bool):
                fail(f"{where}: withdrawn must be true or false")
            if "summary" in obj:
                fail(f"{where}: summary is written by the workflow from the package, never by hand")
    if "reserved.json" not in parsed:
        fail("entries/reserved.json is missing")
    # cross checks
    for rel, obj in parsed.items():
        if rel.startswith("images/") and obj.get("cosignKey") is not None and obj["cosignKey"] not in cosign_keys:
            fail(f"entries/{rel}: cosignKey {obj['cosignKey']} names no keys/{obj['cosignKey']}.pub")
    serials: dict[int, str] = {}
    for rel, obj in parsed.items():
        if not rel.startswith("releases/"):
            continue
        if obj["serial"] in serials:
            fail(f"entries/{rel}: serial {obj['serial']} is also used by entries/{serials[obj['serial']]}")
        serials[obj["serial"]] = rel
        for role, ref in obj["images"].items():
            target = parsed.get(f"images/{ref['name']}/{ref['version']}.json")
            if target is None:
                fail(f"entries/{rel}: images.{role} names no image target {ref['name']} {ref['version']}")
            if role not in target["roles"] and not (role == "egress" and "egress" in target["roles"]):
                fail(f"entries/{rel}: image {ref['name']} {ref['version']} does not carry role {role}")
            if target["withdrawn"] and not obj["withdrawn"]:
                fail(f"entries/{rel}: points to the withdrawn image {ref['name']} {ref['version']}")
        for field, kind in (("modules", "modules"), ("workers", "workers")):
            for name, version in obj.get(field, {}).items():
                target = parsed.get(f"{kind}/{name}/{version}.json")
                if target is None:
                    fail(f"entries/{rel}: {field}.{name} names no target {kind}/{name}/{version}.json")
                if target["withdrawn"] and not obj["withdrawn"]:
                    fail(f"entries/{rel}: points to the withdrawn {kind[:-1]} {name} {version}")
    return parsed


def check_image(obj: dict, name: str, version: str, where: str) -> None:
    exact_fields(obj, where, {"format", "kind", "name", "version", "digest", "roles", "source", "withdrawn"},
                 {"platforms", "origin", "cosignKey", "asset", "imageBytes"})
    if obj["format"] != 1 or obj["kind"] != "image":
        fail(f"{where}: format must be 1 and kind \"image\"")
    if obj["name"] != name or obj["version"] != version:
        fail(f"{where}: name or version does not match the path")
    if not IMAGE_NAME.fullmatch(name) or ":" in name.split("/", 1)[1] or "@" in name:
        fail(f"{where}: name must be a canonical image name without tag or digest")
    if not isinstance(obj["digest"], str) or not re.fullmatch(r"sha256:[0-9a-f]{64}", obj["digest"]):
        fail(f"{where}: digest must be sha256: and 64 lowercase hex digits")
    roles = obj["roles"]
    if not is_str_list(roles) or not roles or len(set(roles)) != len(roles):
        fail(f"{where}: roles must be a non-empty list of distinct strings")
    if not set(roles) <= ROLE_NAMES:
        fail(f"{where}: unknown roles {sorted(set(roles) - ROLE_NAMES)}")
    if "start" in roles and (roles != ["start"] or name != "ghcr.io/i3cm-org/i3cm-start"):
        fail(f"{where}: role start stands alone and only for ghcr.io/i3cm-org/i3cm-start")
    if name == "ghcr.io/i3cm-org/i3cm-start" and roles != ["start"]:
        fail(f"{where}: the image of i3cm-start carries exactly roles [\"start\"]")
    if obj["source"] not in ("own", "foreign", "mirror"):
        fail(f"{where}: source must be own, foreign or mirror")
    if (obj["source"] == "mirror") != ("origin" in obj and obj["origin"] is not None):
        fail(f"{where}: origin is required with source mirror and only there")
    ck = obj.get("cosignKey")
    if ck is not None and (not isinstance(ck, str) or not re.fullmatch(r"cosign-[1-9][0-9]*", ck)):
        fail(f"{where}: cosignKey must be cosign-<n> or null")
    if obj["source"] == "own" and ck is None:
        fail(f"{where}: an own image is signed with cosign: cosignKey is required")
    if ("asset" in obj) != ("assets" in roles):
        fail(f"{where}: asset is required with role assets and only there")
    if not isinstance(obj["withdrawn"], bool):
        fail(f"{where}: withdrawn must be true or false")


def check_release(obj: dict, set_name: str, where: str) -> None:
    exact_fields(obj, where, {"format", "kind", "set", "serial", "start", "images", "kernel", "withdrawn"},
                 {"modules", "workers", "sources"})
    if obj["format"] != 2 or obj["kind"] != "release":
        fail(f"{where}: format must be 2 and kind \"release\"")
    if not SET_NAME.fullmatch(set_name) or obj["set"] != set_name:
        fail(f"{where}: set must equal the file name and be [a-z0-9][a-z0-9.-]*")
    s = obj["serial"]
    if not isinstance(s, int) or isinstance(s, bool) or s < 1:
        fail(f"{where}: serial must be an integer of at least 1")
    exact_fields(obj["start"], f"{where}: start", {"min", "max"}, set())
    lo, hi = semver_key(obj["start"]["min"]), semver_key(obj["start"]["max"])
    if lo is None or hi is None:
        fail(f"{where}: start.min and start.max must be versions (SemVer, without v)")
    if lo > hi:
        fail(f"{where}: start.min is above start.max")
    images = obj["images"]
    if not isinstance(images, dict):
        fail(f"{where}: images must be an object")
    kernel = obj["kernel"]
    exact_fields(kernel, f"{where}: kernel", {"features"}, {"upgradesFrom"})
    if not is_str_list(kernel["features"]) or not all(SET_NAME.fullmatch(f) for f in kernel["features"]):
        fail(f"{where}: kernel.features must be names")
    if not is_str_list(kernel.get("upgradesFrom", [])):
        fail(f"{where}: kernel.upgradesFrom must be a list of set names")
    need = {"db", "kernel", "proxy", "drone", "runner"}
    if "ui-in-kernel" not in kernel["features"]:
        need.add("ui")
    if not need <= images.keys():
        fail(f"{where}: images lacks {sorted(need - images.keys())}")
    allowed = need | {"egress"}
    if not images.keys() <= allowed:
        fail(f"{where}: images has keys not allowed here: {sorted(images.keys() - allowed)}")
    for role, ref in images.items():
        exact_fields(ref, f"{where}: images.{role}", {"name", "version"}, set())
    for field in ("modules", "workers"):
        m = obj.get(field, {})
        if not isinstance(m, dict) or not all(isinstance(v, str) for v in m.values()):
            fail(f"{where}: {field} must map names to versions")
    if not isinstance(obj["withdrawn"], bool):
        fail(f"{where}: withdrawn must be true or false")


def check_against_published(parsed: dict[str, dict], repo: Repo | None) -> None:
    """Serials never go back, and a changed release has a higher serial than the published one."""
    if repo is None:
        return
    t = repo.targets()
    if t is None:
        return
    published = {}
    for path, tf in t.signed.targets.items():
        if path.startswith("releases/"):
            published[path] = strict_json(repo.target_bytes(path, tf), f"published {path}")
    for path, old in published.items():
        new = parsed.get(path)
        if new is None:
            continue
        if new["serial"] < old["serial"]:
            fail(f"entries/{path}: serial {new['serial']} is below the published {old['serial']}")
        if new != old and new["serial"] == old["serial"]:
            fail(f"entries/{path}: content changed, serial must rise above {old['serial']}")
    top = max((o["serial"] for o in published.values()), default=0)
    for path, new in parsed.items():
        if path.startswith("releases/") and path not in published and new["serial"] <= top:
            fail(f"entries/{path}: a new set needs a serial above {top}, the highest published one")


# ---------------------------------------------------------------- network checks


def run(cmd: list[str]) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        fail(f"{' '.join(cmd[:2])} failed: {r.stderr.strip()[-500:]}")
    return r.stdout


def network_checks(files: dict[str, bytes], parsed: dict[str, dict], targets: dict[str, bytes]) -> None:
    """cosign signatures of own images, packages and their signatures, image sizes."""
    for rel, obj in parsed.items():
        if rel.startswith("images/"):
            ref = f"{obj['name']}@{obj['digest']}"
            if obj["source"] == "own" and not obj["withdrawn"]:
                with tempfile.NamedTemporaryFile("wb", suffix=".pub") as k:
                    k.write(files[f"keys/{obj['cosignKey']}.pub"])
                    k.flush()
                    run(["cosign", "verify", "--key", k.name, "--insecure-ignore-tlog=true", ref])
                print(f"cosign signature valid: {ref}")
            if "imageBytes" not in obj and not obj["withdrawn"]:
                sizes = image_bytes(ref)
                if sizes:
                    obj2 = dict(obj)
                    obj2["imageBytes"] = sizes
                    targets[rel] = (json.dumps(obj2, indent=1, ensure_ascii=False) + "\n").encode()
        elif rel.startswith(("modules/", "workers/")) and not obj["withdrawn"]:
            pkg = fetch(obj["package"], f"entries/{rel}: package")
            sig = fetch(obj["sig"], f"entries/{rel}: sig")
            digest = hashlib.sha256(pkg).digest()
            try:
                raw_sig = bytes.fromhex(sig.decode().strip())
            except ValueError:
                fail(f"entries/{rel}: signature is not hex")
            ok = False
            for kname, kdata in files.items():
                if re.fullmatch(r"keys/wasm-[0-9]+\.pub", kname):
                    try:
                        Ed25519PublicKey.from_public_bytes(bytes.fromhex(kdata.decode().strip())).verify(raw_sig, digest)
                        ok = True
                    except Exception:
                        pass
            if not ok:
                fail(f"entries/{rel}: package signature matches no keys/wasm-<n>.pub")
            print(f"package and signature valid: {rel}")


def fetch(ref: dict, where: str) -> bytes:
    req = urllib.request.Request(ref["url"], headers={"User-Agent": "i3cm-registry-tufrepo"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(ref["length"] + 1)
    if len(data) != ref["length"] or hashlib.sha256(data).hexdigest() != ref["sha256"]:
        fail(f"{where}: length or SHA-256 differ from the entry")
    return data


def image_bytes(ref: str) -> dict | None:
    """Packed size per platform, read from the registry with skopeo."""
    if shutil.which("skopeo") is None:
        return None
    raw = json.loads(run(["skopeo", "inspect", "--raw", f"docker://{ref}"]))
    out = {}
    manifests = raw.get("manifests")
    if manifests is None:
        cfg = json.loads(run(["skopeo", "inspect", "--config", "--raw", f"docker://{ref}"]))
        out[f"{cfg.get('os')}/{cfg.get('architecture')}"] = sum(l["size"] for l in raw.get("layers", []))
        return out
    name = ref.split("@", 1)[0]
    for m in manifests:
        p = m.get("platform") or {}
        if p.get("os") in (None, "unknown"):
            continue
        sub = json.loads(run(["skopeo", "inspect", "--raw", f"docker://{name}@{m['digest']}"]))
        out[f"{p['os']}/{p['architecture']}"] = sum(l["size"] for l in sub.get("layers", []))
    return out


def reuse_image_bytes(parsed: dict[str, dict], targets: dict[str, bytes], repo: Repo) -> None:
    """Keeps imageBytes of a published image target whose entry is unchanged."""
    t = repo.targets()
    if t is None:
        return
    for rel, obj in parsed.items():
        if not rel.startswith("images/") or "imageBytes" in obj or rel not in t.signed.targets:
            continue
        old = strict_json(repo.target_bytes(rel, t.signed.targets[rel]), f"published {rel}")
        if "imageBytes" in old and {k: v for k, v in old.items() if k != "imageBytes"} == obj:
            targets[rel] = repo.target_bytes(rel, t.signed.targets[rel])


# ---------------------------------------------------------------- signing steps


def sign_targets(cfg: dict, repo: Repo, root: Root, targets: dict[str, bytes]) -> None:
    """New targets, snapshot and timestamp over the given target files."""
    old_t, old_s, old_ts = repo.targets(), repo.snapshot(), repo.timestamp()
    tgt = Targets(version=(old_t.signed.version + 1) if old_t else 1, spec_version=SPEC_VERSION,
                  expires=expiry(cfg["expires_days"]["targets"]))
    for path, data in sorted(targets.items()):
        tgt.targets[path] = TargetFile.from_data(path, data, ["sha256"])
        repo.write_target(path, data)
    tmd = Metadata(tgt)
    sign(tmd, role_signers(cfg, "targets"))
    verify_role(root, "targets", tmd)
    repo.write_meta(f"{tgt.version}.targets.json", tmd)
    sign_snapshot(cfg, repo, root, tgt.version, old_s, old_ts)


def sign_snapshot(cfg: dict, repo: Repo, root: Root, targets_version: int, old_s, old_ts) -> None:
    snap = Snapshot(version=(old_s.signed.version + 1) if old_s else 1, spec_version=SPEC_VERSION,
                    expires=expiry(cfg["expires_days"]["snapshot"]),
                    meta={"targets.json": MetaFile(version=targets_version)})
    smd = Metadata(snap)
    sign(smd, role_signers(cfg, "snapshot"))
    verify_role(root, "snapshot", smd)
    repo.write_meta(f"{snap.version}.snapshot.json", smd)
    sign_timestamp(cfg, repo, root, smd, old_ts)


def sign_timestamp(cfg: dict, repo: Repo, root: Root, smd: Metadata, old_ts) -> None:
    data = smd.to_bytes(JSONSerializer(compact=False))
    if not data.endswith(b"\n"):
        data += b"\n"
    ts = Timestamp(version=(old_ts.signed.version + 1) if old_ts else 1, spec_version=SPEC_VERSION,
                   expires=expiry(cfg["expires_days"]["timestamp"]),
                   snapshot_meta=MetaFile(version=smd.signed.version, length=len(data),
                                          hashes={"sha256": hashlib.sha256(data).hexdigest()}))
    tsmd = Metadata(ts)
    sign(tsmd, role_signers(cfg, "timestamp"))
    verify_role(root, "timestamp", tsmd)
    repo.write_meta("timestamp.json", tsmd)


def entry_targets(args, cfg: dict, repo: Repo | None) -> dict[str, bytes]:
    files = read_entries(Path(args.entries))
    parsed = check_entries(files)
    check_against_published(parsed, repo)
    targets = dict(files)
    if repo is not None:
        reuse_image_bytes(parsed, targets, repo)
    if not args.offline:
        network_checks(files, {k: v for k, v in parsed.items() if targets[k] == files[k]}, targets)
    return targets


def cmd_root(args) -> None:
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    old = repo.root()
    new_root_keys = set(cfg["keys"]["root"])
    if old is None:
        md = build_root(cfg, 1)
        signers = [signer_from_env("TUF_ROOT_KEY", new_root_keys)]
        sign(md, signers)
        md.verify_delegate("root", md)
        repo.write_meta("1.root.json", md)
        print("wrote metadata/1.root.json")
        sign_targets(cfg, repo, md.signed, entry_targets(args, cfg, None))
        return
    old_root_keys = {old.signed.keys[k].keyval["public"] for k in old.signed.roles["root"].keyids}
    md = build_root(cfg, old.signed.version + 1)
    allowed = old_root_keys | new_root_keys
    signers = [signer_from_env("TUF_ROOT_KEY", allowed)]
    nxt = signer_from_env("TUF_ROOT_KEY_NEXT", allowed, required=False)
    if nxt is not None:
        signers.append(nxt)
    sign(md, signers)
    old.verify_delegate("root", md)  # signed by the previous root
    md.verify_delegate("root", md)  # and by itself
    repo.write_meta(f"{md.signed.version}.root.json", md)
    print(f"wrote metadata/{md.signed.version}.root.json")
    # Sign the rest again under the new root (new keys of a role take effect here).
    old_t = repo.targets()
    targets = {}
    if old_t is not None:
        targets = {p: repo.target_bytes(p, tf) for p, tf in old_t.signed.targets.items()}
    sign_targets(cfg, repo, md.signed, targets)


def cmd_publish(args) -> None:
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    root = repo.root()
    if root is None:
        fail("no root yet: run tuf-root first")
    sign_targets(cfg, repo, root.signed, entry_targets(args, cfg, repo))


def cmd_timestamp(args) -> None:
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    root = repo.root()
    if root is None:
        fail("no root yet: run tuf-root first")
    n = now()
    t, s, ts = repo.targets(), repo.snapshot(), repo.timestamp()
    renew = cfg["renew_days"]
    if t.signed.expires - n < dt.timedelta(days=renew["targets"]):
        targets = {p: repo.target_bytes(p, tf) for p, tf in t.signed.targets.items()}
        sign_targets(cfg, repo, root.signed, targets)
        print("renewed targets, snapshot and timestamp")
    elif s.signed.expires - n < dt.timedelta(days=renew["snapshot"]):
        sign_snapshot(cfg, repo, root.signed, t.signed.version, s, ts)
        print("renewed snapshot and timestamp")
    else:
        sign_timestamp(cfg, repo, root.signed, s, ts)
        print("renewed timestamp")
    days = (root.signed.expires - n).days
    print(f"root expires in {days} days")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"root-days={days}\n")


def cmd_check(args) -> None:
    repo = Repo(Path(args.repo)) if args.repo else None
    cfg = {}
    entry_targets(args, cfg, repo)
    print("entries are valid")


def cmd_verify(args) -> None:
    """Verifies the whole repository from 1.root.json with python-tuf's own client."""
    from tuf.ngclient import Updater
    from tuf.ngclient.fetcher import FetcherInterface
    from tuf.api.exceptions import DownloadHTTPError

    base = Path(args.repo).resolve()

    class Local(FetcherInterface):
        def _fetch(self, url):
            p = base / url.removeprefix("local:/")
            if not p.is_file():
                raise DownloadHTTPError("not found", 404)
            return iter([p.read_bytes()])

    with tempfile.TemporaryDirectory() as d:
        u = Updater(metadata_dir=d, metadata_base_url="local:/metadata/", target_base_url="local:/targets/",
                    target_dir=d, fetcher=Local(), bootstrap=(base / "metadata/1.root.json").read_bytes())
        u.refresh()
        t = Metadata.from_file(str(Path(d) / "targets.json"))
        for path in t.signed.targets:
            info = u.get_targetinfo(path)
            if info is None:
                fail(f"python-tuf finds no target {path}")
            u.download_target(info, str(Path(d) / "x"))
        print(f"python-tuf accepts the repository ({len(t.signed.targets)} targets)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    for name in ("root", "publish", "timestamp", "check", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--repo", required=name != "check")
        if name in ("root", "publish", "timestamp"):
            p.add_argument("--config", required=True)
        if name in ("root", "publish", "check"):
            p.add_argument("--entries", required=True)
            p.add_argument("--offline", action="store_true")
    args = ap.parse_args()
    try:
        {"root": cmd_root, "publish": cmd_publish, "timestamp": cmd_timestamp, "check": cmd_check,
         "verify": cmd_verify}[args.cmd](args)
    except Fail as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
