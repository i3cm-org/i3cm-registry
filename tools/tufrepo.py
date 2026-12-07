#!/usr/bin/env python3
"""Signs the list of i3cm-org: TUF metadata on the branch `tuf`, made with python-tuf.

The three workflows call this tool and nothing else signs:

    tufrepo.py plan      --repo <tuf checkout> --config tuf-config.json      (no keys; what root would change)
    tufrepo.py root      --repo <tuf checkout> --config tuf-config.json      (TUF_ROOT_KEY[_NEXT] only)
    tufrepo.py resign    --repo <tuf checkout> --entries entries --config tuf-config.json
    tufrepo.py publish   --repo <tuf checkout> --entries entries --config tuf-config.json
    tufrepo.py timestamp --repo <tuf checkout> --config tuf-config.json
    tufrepo.py check     --entries entries [--repo <tuf checkout>]      (no keys; for pull requests)
    tufrepo.py pending   --entries entries --repo <tuf checkout>         (no keys; entries not yet signed?)
    tufrepo.py verify    --repo <tuf checkout> [--allow-expired]         (no keys)

`root` writes only the next root; `resign` (in a second job, with the other three keys) signs
targets, snapshot and timestamp under it: the first time from the entries, later from the
published targets. So the root key and the other keys never meet in one job.

Private keys come only from the environment (TUF_ROOT_KEY, TUF_ROOT_KEY_NEXT, TUF_TARGETS_KEY,
TUF_SNAPSHOT_KEY, TUF_TIMESTAMP_KEY), are never printed, never passed to a subprocess, and must
match a public key named in tuf-config.json. Accepted forms: PEM (PKCS#8, unencrypted), 64 hex digits (seed), 128 hex digits
(seed and public key), or the same 32/64 bytes in base64.

Layout of the branch `tuf` (consistent_snapshot):

    metadata/<n>.root.json  metadata/<n>.targets.json  metadata/<n>.snapshot.json  metadata/timestamp.json
    targets/<dir>/<sha256>.<name>

Network checks (cosign signature of own images, packages and their signatures, image sizes
with skopeo) run unless --offline is given; a missing cosign or skopeo is an error. The test
repositories of i3cm-start use --offline.

A published image, module or worker target never changes: the only change allowed is
`withdrawn` from false to true (and `imageBytes`, which this tool writes). A changed release set
needs a higher `serial`. Both are checked against every state ever published on `tuf`.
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
from cryptography.hazmat.primitives.asymmetric import ec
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
U64_MAX = 2**64 - 1
# Packages are read into memory by the workflow; a module package is far below this.
MAX_PACKAGE = 1024 * 1024 * 1024
# What the proxy of i3cm-start reads, in the same bounds (crates/trustcheck, crates/policy).
MAX_FEATURES = 64
MAX_IMAGE_NAME = 255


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

    def targets_versions(self) -> list[int]:
        out = []
        if self.meta.is_dir():
            for p in self.meta.iterdir():
                m = re.fullmatch(r"([1-9][0-9]*)\.targets\.json", p.name)
                if m:
                    out.append(int(m.group(1)))
        return sorted(out)

    def history(self) -> dict[str, dict]:
        """Every target path ever published, with its content in the latest state that had it."""
        out: dict[str, dict] = {}
        for v in self.targets_versions():
            t = self.load(f"{v}.targets.json")
            for path, tf in t.signed.targets.items():
                if path.endswith(".json"):
                    out[path] = strict_json(self.target_bytes(path, tf), f"published {path} (targets {v})")
        return out

    def target_bytes(self, path: str, tf: TargetFile) -> bytes:
        d, _, base = path.rpartition("/")
        p = self.targets_dir / d / f"{tf.hashes['sha256']}.{base}" if d else self.targets_dir / f"{tf.hashes['sha256']}.{base}"
        if not p.is_file():
            fail(f"published target {path} ({p.name}) is missing on the branch tuf")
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
        obj = json.loads(text, object_pairs_hook=pairs, parse_float=no_float,
                         parse_constant=lambda c: fail(f"{where}: {c}"))
    except json.JSONDecodeError as e:
        fail(f"{where}: invalid JSON: {e}")

    def no_surrogate(x):
        # A lone surrogate (\ud800) is valid for Python's json, not for the proxy's reader.
        if isinstance(x, str):
            if any(0xD800 <= ord(c) <= 0xDFFF for c in x):
                fail(f"{where}: a string carries a lone surrogate")
        elif isinstance(x, dict):
            for k, v in x.items():
                no_surrogate(k)
                no_surrogate(v)
        elif isinstance(x, list):
            for v in x:
                no_surrogate(v)

    no_surrogate(obj)
    return obj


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


def semver_key(v):
    if not isinstance(v, str):
        return None
    m = SEMVER.fullmatch(v)
    if not m:
        return None
    pre = m.group(4)
    core = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    if max(core) > U64_MAX:
        return None  # the proxy reads each part as a 64-bit number
    if pre is None:
        return (core, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    if any(i[0] == 0 and i[1] > U64_MAX for i in ids):
        return None
    return (core, 0, ids)


def is_int(x) -> bool:
    return type(x) is int  # not bool


def check_format(obj: dict, where: str, fmt: int, kind: str) -> None:
    if not is_int(obj["format"]) or obj["format"] != fmt or obj["kind"] != kind:
        fail(f"{where}: format must be {fmt} and kind \"{kind}\"")


def canonical_image_name(name: str) -> str | None:
    """The canonical form the proxy uses (crates/policy image::canonical_name), or None."""
    if not name or len(name) > MAX_IMAGE_NAME or "@" in name or "/" not in name:
        return None
    registry, path = name.split("/", 1)
    if not ("." in registry or ":" in registry or registry == "localhost"):
        return None
    reg = registry.lower()
    host, port = (reg.rsplit(":", 1) + [None])[:2] if ":" in reg else (reg, None)
    host = host[:-1] if host.endswith(".") else host
    if not host or not re.fullmatch(r"[a-z0-9.-]+", host) or host.startswith(".") or ".." in host:
        return None
    if port is not None:
        if not re.fullmatch(r"[0-9]{1,5}", port):
            return None
        if port == "443":
            port = None
    if host in ("index.docker.io", "registry-1.docker.io"):
        host = "docker.io"
    parts = []
    for part in path.split("/"):
        if ":" in part:
            return None
        part = part.lower()
        if not (1 <= len(part) <= 128) or not re.fullmatch(r"[a-z0-9]+(?:(?:[._-]|__)[a-z0-9]+)*", part):
            return None
        parts.append(part)
    if host == "docker.io" and len(parts) == 1:
        parts.insert(0, "library")
    return f"{host}{':' + port if port else ''}/{'/'.join(parts)}"


def is_short_name(s) -> bool:
    return isinstance(s, str) and re.fullmatch(r"[a-z][a-z0-9]{1,11}", s) is not None


def is_module_prefix(s) -> bool:
    return isinstance(s, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,63}", s) is not None


def under_prefix(name: str, prefix: str) -> bool:
    """A module name belongs to a reserved prefix: the prefix itself or `<prefix>-…`."""
    bounded = prefix if prefix.endswith("-") else prefix + "-"
    return name == prefix.rstrip("-") or name.startswith(bounded)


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
    if not is_int(r["length"]) or not 1 <= r["length"] <= MAX_PACKAGE:
        fail(f"{where}.length must be an integer from 1 to {MAX_PACKAGE}")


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
                try:
                    k = serialization.load_pem_public_key(data)
                except ValueError:
                    fail(f"{where}: not a PEM public key")
                if not (isinstance(k, ec.EllipticCurvePublicKey) and isinstance(k.curve, ec.SECP256R1)):
                    fail(f"{where}: a cosign key is ECDSA P-256")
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
            check_format(obj, where, 1, "reserved")
            if not is_str_list(obj["shortNames"]) or not is_str_list(obj["modulePrefixes"]):
                fail(f"{where}: shortNames and modulePrefixes are lists of strings")
            # The same form i3cm-start asks of the short name and the module prefix of a list
            # of one's own; anything else would reserve nothing.
            for s in obj["shortNames"]:
                if not is_short_name(s):
                    fail(f"{where}: short name {s!r} is not [a-z][a-z0-9]{{1,11}}")
            for s in obj["modulePrefixes"]:
                if not is_module_prefix(s):
                    fail(f"{where}: module prefix {s!r} is not [a-z][a-z0-9-]{{0,63}}")
            for field in ("shortNames", "modulePrefixes"):
                if len(set(obj[field])) != len(obj[field]):
                    fail(f"{where}: {field} names a value twice")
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
            check_format(obj, where, 1, kind[:-1])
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
    # Every package of the list of i3cm-org lies under a reserved prefix, so that no list of
    # one's own can name a package next to it (reserved.json: "all modules of i3cm-org").
    prefixes = parsed["reserved.json"]["modulePrefixes"]
    for rel in parsed:
        m = re.fullmatch(r"(modules|workers)/([^/]+)/[^/]+\.json", rel)
        if m and not any(under_prefix(m.group(2), p) for p in prefixes):
            fail(f"entries/{rel}: {m.group(2)} lies under no prefix of reserved.json modulePrefixes")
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
    check_format(obj, where, 1, "image")
    if obj["name"] != name or obj["version"] != version:
        fail(f"{where}: name or version does not match the path")
    if (not IMAGE_NAME.fullmatch(name) or ":" in name.split("/", 1)[1] or "@" in name
            or canonical_image_name(name) != name):
        fail(f"{where}: name must be a canonical image name without tag or digest")
    if "imageBytes" in obj:
        fail(f"{where}: imageBytes is read by the workflow from the registry, never written by hand")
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
    if name == "ghcr.io/i3cm-org/i3cm-start" and obj["source"] != "own":
        fail(f"{where}: the image of i3cm-start is own and signed with cosign")
    if obj["source"] not in ("own", "foreign", "mirror"):
        fail(f"{where}: source must be own, foreign or mirror")
    if (obj["source"] == "mirror") != ("origin" in obj and obj["origin"] is not None):
        fail(f"{where}: origin is required with source mirror and only there")
    if obj.get("origin") is not None and not isinstance(obj["origin"], str):
        fail(f"{where}: origin is a string")
    ck = obj.get("cosignKey")
    if ck is not None and (not isinstance(ck, str) or not re.fullmatch(r"cosign-[1-9][0-9]*", ck)):
        fail(f"{where}: cosignKey must be cosign-<n> or null")
    if obj["source"] == "own" and ck is None:
        fail(f"{where}: an own image is signed with cosign: cosignKey is required")
    if ("asset" in obj) != ("assets" in roles):
        fail(f"{where}: asset is required with role assets and only there")
    if "asset" in obj and not isinstance(obj["asset"], str):
        fail(f"{where}: asset is a string")
    if not isinstance(obj["withdrawn"], bool):
        fail(f"{where}: withdrawn must be true or false")


def check_release(obj: dict, set_name: str, where: str) -> None:
    exact_fields(obj, where, {"format", "kind", "set", "serial", "start", "images", "kernel", "withdrawn"},
                 {"modules", "workers", "sources"})
    check_format(obj, where, 2, "release")
    if not SET_NAME.fullmatch(set_name) or obj["set"] != set_name:
        fail(f"{where}: set must equal the file name and be [a-z0-9][a-z0-9.-]*")
    s = obj["serial"]
    if not is_int(s) or not 1 <= s <= U64_MAX:
        fail(f"{where}: serial must be an integer from 1 to 2^64-1")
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
    if len(kernel["features"]) > MAX_FEATURES:
        fail(f"{where}: kernel.features names more than {MAX_FEATURES}")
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
        if not isinstance(ref["name"], str) or not isinstance(ref["version"], str):
            fail(f"{where}: images.{role}: name and version are strings")
    for field in ("modules", "workers"):
        m = obj.get(field, {})
        if not isinstance(m, dict) or not all(isinstance(v, str) for v in m.values()):
            fail(f"{where}: {field} must map names to versions")
    if not isinstance(obj["withdrawn"], bool):
        fail(f"{where}: withdrawn must be true or false")


def check_against_published(parsed: dict[str, dict], repo: Repo | None) -> None:
    """Against every state ever published on `tuf`:

    - a published image, module or worker target never changes; allowed is only `withdrawn`
      from false to true (and `imageBytes`, written by this tool, not by the entry);
    - the `serial` of a release set never goes back, rises with every change of the set, and
      a set that was never published needs a serial above every serial published so far.

    A target missing from the entries is withdrawn; brought back, it must be what it was.
    """
    if repo is None:
        return
    history = repo.history()
    for path, old in history.items():
        new = parsed.get(path)
        if new is None:
            continue
        if path.startswith(("images/", "modules/", "workers/")):
            was = {k: v for k, v in old.items() if k != "imageBytes"}
            if new == was:
                continue
            if {k: v for k, v in new.items() if k != "withdrawn"} == {k: v for k, v in was.items() if k != "withdrawn"} \
                    and was["withdrawn"] is False and new["withdrawn"] is True:
                continue
            if was["withdrawn"] is True and new.get("withdrawn") is False:
                fail(f"entries/{path}: a withdrawn target is not brought back; publish a new version")
            fail(f"entries/{path}: a published target does not change (only withdrawn: false -> true); "
                 "publish a new version")
        elif path.startswith("releases/"):
            if new["serial"] < old["serial"]:
                fail(f"entries/{path}: serial {new['serial']} is below the published {old['serial']}")
            if new != old and new["serial"] == old["serial"]:
                fail(f"entries/{path}: content changed, serial must rise above {old['serial']}")
    top = max((o["serial"] for p, o in history.items() if p.startswith("releases/")), default=0)
    for path, new in parsed.items():
        if path.startswith("releases/") and path not in history and new["serial"] <= top:
            fail(f"entries/{path}: a new set needs a serial above {top}, the highest published one")


# ---------------------------------------------------------------- network checks


# What a subprocess (cosign, skopeo) sees of the environment: never the TUF_* keys.
PASS_ENV = ("PATH", "HOME", "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "DOCKER_CONFIG", "REGISTRY_AUTH_FILE",
            "CONTAINERS_REGISTRIES_CONF", "SSL_CERT_FILE", "SSL_CERT_DIR", "TMPDIR", "LANG")


def run(cmd: list[str]) -> str:
    if shutil.which(cmd[0]) is None:
        fail(f"{cmd[0]} is not installed; the network checks need it (or use --offline where allowed)")
    env = {k: os.environ[k] for k in PASS_ENV if k in os.environ}
    r = subprocess.run(cmd, capture_output=True, text=True, env=env)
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
            if not obj["withdrawn"]:
                sizes = image_bytes(ref)
                print(f"imageBytes of {ref}: {sizes}")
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
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            data = r.read(ref["length"] + 1)
    except OSError as e:
        fail(f"{where}: {ref['url']} cannot be read: {e}")
    if len(data) != ref["length"] or hashlib.sha256(data).hexdigest() != ref["sha256"]:
        fail(f"{where}: length or SHA-256 differ from the entry")
    return data


def image_bytes(ref: str) -> dict | None:
    """Packed size per platform, read from the registry with skopeo (required)."""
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


def root_summary(old: Metadata[Root] | None, new: Metadata[Root]) -> str:
    """What a new root changes, for the person who approves the run."""
    def keys(md, role):
        return sorted(md.signed.keys[k].keyval["public"] for k in md.signed.roles[role].keyids)

    lines = [f"root {new.signed.version}: expires {new.signed.expires:%Y-%m-%dT%H:%M:%SZ}"
             + (f" (root {old.signed.version} expires {old.signed.expires:%Y-%m-%dT%H:%M:%SZ})" if old else "")]
    for r in ROLES:
        k_new = keys(new, r)
        k_old = keys(old, r) if old else None
        th = new.signed.roles[r].threshold
        state = "new" if old is None else ("unchanged" if k_old == k_new and old.signed.roles[r].threshold == th
                                           else f"changed (was {', '.join(k_old)})")
        lines.append(f"  {r}: {', '.join(k_new)}, threshold {th}: {state}")
    return "\n".join(lines)


def write_summary(text: str) -> None:
    step = os.environ.get("GITHUB_STEP_SUMMARY")
    if step:
        with open(step, "a") as f:
            f.write(f"```\n{text}\n```\n")


def cmd_plan(args) -> None:
    """What the next root would change (keys, thresholds, expiry), unsigned; for the approver."""
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    old = repo.root()
    summary = root_summary(old, build_root(cfg, old.signed.version + 1 if old else 1))
    print(summary)
    write_summary("next root, not signed yet:\n" + summary)


def cmd_root(args) -> None:
    """Writes the next root, signed by the root key (and the next root key); nothing else."""
    for var in ("TUF_TARGETS_KEY", "TUF_SNAPSHOT_KEY", "TUF_TIMESTAMP_KEY"):
        if os.environ.get(var, "").strip():
            fail(f"{var} is set: the root job holds the root keys only")
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    old = repo.root()
    new_root_keys = set(cfg["keys"]["root"])
    if old is None:
        md = build_root(cfg, 1)
        sign(md, [signer_from_env("TUF_ROOT_KEY", new_root_keys)])
        md.verify_delegate("root", md)
    else:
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
    name = f"{md.signed.version}.root.json"
    repo.write_meta(name, md)
    summary = root_summary(old, md)
    print(f"wrote metadata/{name}\n{summary}")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"name={name}\n")
            f.write(f"root={base64.b64encode((repo.meta / name).read_bytes()).decode()}\n")
    write_summary(summary)


def verified_root(repo: Repo) -> Metadata[Root]:
    """The newest root, after checking the whole chain from 1.root.json."""
    vs = repo.root_versions()
    if not vs:
        fail("no root yet: run tuf-root first")
    prev = repo.load("1.root.json")
    prev.verify_delegate("root", prev)
    for v in vs[1:]:
        cur = repo.load(f"{v}.root.json")
        if cur.signed.version != v:
            fail(f"{v}.root.json carries version {cur.signed.version}")
        prev.verify_delegate("root", cur)
        cur.verify_delegate("root", cur)
        prev = cur
    return prev


def cmd_resign(args) -> None:
    """Signs targets, snapshot and timestamp under the newest root (after `root`)."""
    for var in ("TUF_ROOT_KEY", "TUF_ROOT_KEY_NEXT"):
        if os.environ.get(var, "").strip():
            fail(f"{var} is set: the root key stays in the root job")
    cfg = load_config(Path(args.config))
    repo = Repo(Path(args.repo))
    root = verified_root(repo)
    old_t = repo.targets()
    if old_t is None:
        targets = entry_targets(args, cfg, None)  # the first state
    else:
        targets = {p: repo.target_bytes(p, tf) for p, tf in old_t.signed.targets.items()}
    sign_targets(cfg, repo, root.signed, targets)
    print(f"signed targets, snapshot and timestamp under root {root.signed.version}")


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
    notices = [d for d in cfg.get("root_notice_days", []) if days <= d]
    print(f"root {root.signed.version} expires in {days} days")
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"root-days={days}\n")
            f.write(f"root-version={root.signed.version}\n")
            # the thresholds of root_notice_days already reached: one issue for each
            f.write(f"root-notices={' '.join(str(d) for d in notices)}\n")


def cmd_pending(args) -> None:
    """Whether the entries on main differ from the published targets (no keys, no network).

    Prints pending=true|false (also to GITHUB_OUTPUT). Entries that fail the checks count as
    pending: tuf-publish then fails where it can be seen."""
    repo = Repo(Path(args.repo))
    t = repo.targets()
    try:
        files = read_entries(Path(args.entries))
        parsed = check_entries(files)
        targets = dict(files)
        reuse_image_bytes(parsed, targets, repo)
        published = {p: repo.target_bytes(p, tf) for p, tf in t.signed.targets.items()} if t else {}
        pending = targets != published
        why = ", ".join(sorted(set(targets) ^ set(published))
                        + sorted(p for p in set(targets) & set(published) if targets[p] != published[p]))
    except Fail as e:
        pending, why = True, f"entries do not pass the checks: {e}"
    print(f"pending={'true' if pending else 'false'}" + (f" ({why})" if pending else ""))
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a") as f:
            f.write(f"pending={'true' if pending else 'false'}\n")


def cmd_check(args) -> None:
    repo = Repo(Path(args.repo)) if args.repo else None
    cfg = {}
    entry_targets(args, cfg, repo)
    print("entries are valid")


def cmd_verify(args) -> None:
    """Verifies the whole repository from 1.root.json with python-tuf's own client."""
    from tuf.ngclient import Updater
    from tuf.ngclient.fetcher import FetcherInterface
    from tuf.api.exceptions import DownloadHTTPError, ExpiredMetadataError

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
        try:
            u.refresh()
        except ExpiredMetadataError as e:
            if not args.allow_expired:
                raise
            # A pull request that repairs an expired list must not fail on the expiry itself.
            print(f"::warning::the published list has expired ({e}); signatures not checked further")
            return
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
    for name in ("plan", "root", "resign", "publish", "timestamp", "check", "pending", "verify"):
        p = sub.add_parser(name)
        p.add_argument("--repo", required=name != "check")
        if name in ("plan", "root", "resign", "publish", "timestamp"):
            p.add_argument("--config", required=True)
        if name in ("resign", "publish", "check", "pending"):
            p.add_argument("--entries", required=True)
        if name in ("resign", "publish", "check"):
            p.add_argument("--offline", action="store_true")
        if name == "verify":
            p.add_argument("--allow-expired", action="store_true")
    args = ap.parse_args()
    try:
        {"plan": cmd_plan, "root": cmd_root, "resign": cmd_resign, "publish": cmd_publish, "timestamp": cmd_timestamp,
         "check": cmd_check, "pending": cmd_pending, "verify": cmd_verify}[args.cmd](args)
    except Fail as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
