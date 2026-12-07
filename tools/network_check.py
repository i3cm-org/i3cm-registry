#!/usr/bin/env python3
"""Dry run of the network checks of tools/tufrepo.py, with throwaway keys only.

    python -I tools/network_check.py

Run by the workflow network-check: it needs cosign, skopeo, a registry on localhost:5000
(registries.conf marks it insecure for skopeo) and the network to Docker Hub. The script

- copies a small public image (index and one platform) into the local registry and signs both
  with a throwaway cosign key, without a transparency log, as the release workflow signs;
- writes a throwaway package and its signature in the format of the release workflow
  (ed25519 over the 32 bytes of the package's SHA-256, hex) and serves them over https;
- builds a throwaway list from these entries with `root` and `resign` (network checks on) and
  checks that imageBytes were read per platform;
- and checks that each of these is refused: an unsigned own image, an image signed with another
  key, a digest that was not signed, a package signed with another key, a changed package, and
  a run without skopeo or without cosign.

Nothing here is published, and no key of the list is used.
"""

import functools
import hashlib
import http.server
import json
import os
import shutil
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

from cryptography.hazmat.primitives import serialization as ser
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = Path(__file__).resolve().parent
TOOL = HERE / "tufrepo.py"
UPSTREAM = "docker.io/library/busybox@sha256:a7dbc319b1438115a207e11930dc4bb3e643dcb3ec0bdd694bb36cd8fad289ec"
REG = "localhost:5000/test"
PORT = 8443
results: list[str] = []


def sh(*cmd, env=None, input=None) -> str:
    r = subprocess.run(cmd, capture_output=True, text=True, env=env, input=input)
    if r.returncode != 0:
        sys.exit(f"{' '.join(cmd)} failed:\n{r.stderr}")
    return r.stdout


def ed_key(seed: int):
    k = Ed25519PrivateKey.from_private_bytes(bytes([seed]) * 32)
    pem = k.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()).decode()
    return k, pem, k.public_key().public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw).hex()


def main() -> None:
    work = Path(tempfile.mkdtemp())
    cos = dict(os.environ, COSIGN_PASSWORD="")

    # images in the local registry
    sh("skopeo", "copy", "--all", "--preserve-digests", "--dest-tls-verify=false",
       f"docker://{UPSTREAM}", f"docker://{REG}/multi:1")
    index = json.loads(sh("skopeo", "inspect", "--raw", "--tls-verify=false", f"docker://{REG}/multi:1"))
    idx_digest = "sha256:" + hashlib.sha256(
        sh("skopeo", "inspect", "--raw", "--tls-verify=false", f"docker://{REG}/multi:1").encode()).hexdigest()
    amd64 = next(m["digest"] for m in index["manifests"]
                 if m.get("platform", {}).get("os") == "linux" and m["platform"].get("architecture") == "amd64")
    upstream_name = UPSTREAM.split("@")[0]
    for repo in ("single", "unsigned", "wrongkey"):
        sh("skopeo", "copy", "--preserve-digests", "--dest-tls-verify=false",
           f"docker://{upstream_name}@{amd64}", f"docker://{REG}/{repo}:1")
    for prefix in ("c9", "c8"):
        sh("cosign", "generate-key-pair", "--output-key-prefix", str(work / prefix), env=cos)
    for ref, k in ((f"{REG}/multi@{idx_digest}", "c9"), (f"{REG}/single@{amd64}", "c9"),
                   (f"{REG}/wrongkey@{amd64}", "c8")):
        sh("cosign", "sign", "--key", str(work / f"{k}.key"), "--tlog-upload=false", "-y", ref, env=cos)
    print(f"index {idx_digest}, linux/amd64 {amd64}")

    # a package and its signature, served over https
    srv = work / "srv"
    srv.mkdir()
    pkg = os.urandom(4096)
    wk, _, wpub = ed_key(91)
    other, _, _ = ed_key(92)
    (srv / "p.tar.gz").write_bytes(pkg)
    (srv / "p.tar.gz.sig").write_text(wk.sign(hashlib.sha256(pkg).digest()).hex() + "\n")
    (srv / "other.sig").write_text(other.sign(hashlib.sha256(pkg).digest()).hex() + "\n")
    (srv / "changed.tar.gz").write_bytes(pkg[:-1] + bytes([pkg[-1] ^ 1]))
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
       "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost",
       "-keyout", str(work / "tls.key"), "-out", str(work / "tls.pem"))
    server = http.server.ThreadingHTTPServer(
        ("127.0.0.1", PORT), functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(srv)))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(str(work / "tls.pem"), str(work / "tls.key"))
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()

    def ref(name):
        b = (srv / name).read_bytes()
        return {"url": f"https://localhost:{PORT}/{name}", "sha256": hashlib.sha256(b).hexdigest(), "length": len(b)}

    def image(repo, digest, source="own", key="cosign-9", version="1"):
        name = f"{REG}/{repo}" if "/" not in repo else repo
        return f"images/{name}/{version}.json", {
            "format": 1, "kind": "image", "name": name, "version": version, "digest": digest,
            "roles": ["drone"], "source": source, "cosignKey": key if source == "own" else None, "withdrawn": False}

    def module(package="p.tar.gz", sig="p.tar.gz.sig"):
        return "modules/example/9.0.0.json", {
            "format": 1, "kind": "module", "name": "example", "version": "9.0.0", "package": ref(package),
            "sig": ref(sig), "withdrawn": False}

    good = dict([image("multi", idx_digest), image("single", amd64),
                 image(upstream_name, UPSTREAM.split("@")[1], "foreign", version="1.37.0"), module()])

    def entries(files: dict) -> Path:
        d = Path(tempfile.mkdtemp(dir=work)) / "entries"
        shutil.copytree(HERE.parent / "entries", d)
        shutil.copy(work / "c9.pub", d / "keys/cosign-9.pub")
        (d / "keys/wasm-9.pub").write_text(wpub + "\n")
        for rel, obj in files.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(json.dumps(obj, indent=1) + "\n")
        return d

    base_env = {k: v for k, v in os.environ.items() if not k.startswith("TUF_")}
    base_env["SSL_CERT_FILE"] = str(work / "tls.pem")

    def tool(*args, env=None):
        return subprocess.run([sys.executable, "-I", str(TOOL), *args], capture_output=True, text=True,
                              env=env or base_env)

    # 1. a throwaway list from the good entries, network checks on
    keys = {r: ed_key(n) for r, n in (("root", 81), ("targets", 82), ("snapshot", 83), ("timestamp", 84))}
    cfg = json.loads((HERE.parent / "tuf-config.json").read_text())
    cfg["keys"] = {r: [k[2]] for r, k in keys.items()}
    (work / "cfg.json").write_text(json.dumps(cfg))
    repo, ents = work / "tuf", entries(good)
    r = tool("root", "--repo", str(repo), "--config", str(work / "cfg.json"),
             env=dict(base_env, TUF_ROOT_KEY=keys["root"][1]))
    assert r.returncode == 0, r.stderr
    r = tool("resign", "--repo", str(repo), "--entries", str(ents), "--config", str(work / "cfg.json"),
             env=dict(base_env, TUF_TARGETS_KEY=keys["targets"][1], TUF_SNAPSHOT_KEY=keys["snapshot"][1],
                      TUF_TIMESTAMP_KEY=keys["timestamp"][1]))
    print(r.stdout)
    assert r.returncode == 0, r.stderr
    r = tool("verify", "--repo", str(repo))
    assert r.returncode == 0, r.stderr
    targets = json.loads((repo / "metadata/1.targets.json").read_text())["signed"]["targets"]
    for rel in good:
        if rel.startswith("images/"):
            info = targets[rel]
            obj = json.loads(next((repo / "targets").glob(f"{rel.rsplit('/', 1)[0]}/{info['hashes']['sha256']}.*"))
                             .read_text())
            sizes = obj.get("imageBytes")
            assert sizes and all(isinstance(v, int) and v > 0 for v in sizes.values()), (rel, sizes)
            assert "linux/amd64" in sizes, (rel, sizes)
            if "multi" in rel or "busybox" in rel:
                assert len(sizes) > 1, (rel, sizes)
            results.append(f"accepted and signed: {rel}, imageBytes {sizes}")
    results.append(f"accepted and signed: {module()[0]} (package signature valid)")

    # 2. what must be refused
    def refused(what, files, want, env=None):
        r = tool("check", "--entries", str(entries(files)), env=env)
        assert r.returncode != 0, f"{what}: accepted"
        assert want in r.stderr, f"{what}: {r.stderr}"
        results.append(f"refused as it must be: {what}: {r.stderr.strip()}")

    refused("own image without signature", dict([image("unsigned", amd64)]), "cosign verify failed")
    refused("own image signed with another key", dict([image("wrongkey", amd64)]), "cosign verify failed")
    refused("digest that was not signed", dict([image("multi", amd64)]), "cosign verify failed")
    refused("package signed with another key", dict([module(sig="other.sig")]), "matches no keys/wasm")
    m = module()
    m[1]["package"]["url"] = f"https://localhost:{PORT}/changed.tar.gz"
    refused("package changed after the entry was written", dict([m]), "length or SHA-256 differ")
    tools = work / "bin"
    tools.mkdir()
    os.symlink(shutil.which("cosign"), tools / "cosign")
    refused("no skopeo", dict([image(upstream_name, UPSTREAM.split("@")[1], "foreign", version="1.37.0")]),
            "skopeo is not installed", env=dict(base_env, PATH=str(tools)))
    (tools / "cosign").unlink()
    os.symlink(shutil.which("skopeo"), tools / "skopeo")
    refused("no cosign", dict([image("single", amd64)]), "cosign is not installed", env=dict(base_env, PATH=str(tools)))
    server.shutdown()
    print("\n".join(results))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as f:
            f.write("### Network checks, dry run\n\n" + "\n".join(f"- {x}" for x in results) + "\n")


if __name__ == "__main__":
    main()
