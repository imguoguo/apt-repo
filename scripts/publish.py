#!/usr/bin/env python3
"""Sipeed APT repository publisher.

Manifest-driven: git tracks only signed metadata (dists/) and manifest.json;
.deb files are never committed. Debs are sourced from the official release CDN
and verified against the OTA manifests' SHA-512 before entering the pool.

Subcommands
  import  --suite SUITE [--channel stable|preview]
          Import the release currently published on the CDN into manifest.json
          and the local pool cache.
  build   [--no-sign] [--key KEYID] [--gnupghome DIR]
          Regenerate dists/ (Packages, Release, InRelease, Release.gpg) from
          manifest.json + local pool cache.
  fetch   --out DIR
          (CI) Re-download and verify every pool deb per manifest.json, then
          assemble the full site (pool + dists + keyring) into DIR.
  verify-keyring FILE
          Assert a keyring export contains no private key material.
"""

import argparse
import base64
import gzip
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from email.utils import formatdate
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "manifest.json"
CACHE = ROOT / "cache"
DISTS = ROOT / "dists"
KEYRING_FILES = ["sipeed-archive-keyring.gpg", "sipeed-archive-keyring.asc"]
KEEP_VERSIONS = 5

SUITES = {
    "nanokvm-go": {
        "arch": "armhf",
        "cdn_base": "https://cdn.sipeed.com/nanokvm-go",
        "latest_json": "latest.json",
    },
    "nanokvm-pro": {
        "arch": "arm64",
        "cdn_base": "https://cdn.sipeed.com/nanokvm",
        "latest_json": "nanokvm_pro_latest.json",
    },
}


def die(msg):
    print(f"FATAL: {msg}", file=sys.stderr)
    sys.exit(1)


def fetch_url(url):
    req = urllib.request.Request(url, headers={"User-Agent": "sipeed-apt-publish/1"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return r.read()


def sha512_b64(data):
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def load_manifest():
    if MANIFEST.exists():
        return json.loads(MANIFEST.read_text())
    return {"suites": {}}


def save_manifest(m):
    MANIFEST.write_text(json.dumps(m, indent=2, ensure_ascii=False) + "\n")


def safe_extract_debs(tarball_path, dest):
    """Extract only top-level-dir *.deb and *.json members, refusing path tricks."""
    out = {}
    with tarfile.open(tarball_path, "r:gz") as tf:
        for m in tf.getmembers():
            name = Path(m.name)
            if name.is_absolute() or ".." in name.parts:
                die(f"tarball member escapes extraction dir: {m.name}")
            if not m.isfile() or name.suffix not in (".deb", ".json"):
                continue
            data = tf.extractfile(m).read()
            target = dest / name.name
            target.write_bytes(data)
            out[name.name] = target
    return out


def cmd_import(args):
    suite = args.suite
    cfg = SUITES.get(suite) or die(f"unknown suite {suite}")
    base = cfg["cdn_base"] + ("/preview" if args.channel == "preview" else "")
    latest = json.loads(fetch_url(f"{base}/{cfg['latest_json']}"))
    version, name = latest["version"], latest["name"]
    print(f"==> {suite} {args.channel}: version {version} ({name})")

    manifest = load_manifest()
    entry_list = manifest["suites"].setdefault(suite, {"versions": []})["versions"]
    if any(v["version"] == version for v in entry_list):
        print("already in manifest; re-verifying cache only")

    tarball_url = f"{base}/{name}"
    data = fetch_url(tarball_url)
    if len(data) != latest["size"]:
        die(f"tarball size mismatch: {len(data)} != {latest['size']}")
    if sha512_b64(data) != latest["sha512"]:
        die("tarball sha512 mismatch against latest.json")
    print(f"    tarball ok: {len(data)} bytes, sha512 verified")

    pool_dir = CACHE / "pool" / suite
    pool_dir.mkdir(parents=True, exist_ok=True)
    debs = []
    with tempfile.TemporaryDirectory() as td:
        tmp_tar = Path(td) / name
        tmp_tar.write_bytes(data)
        files = safe_extract_debs(tmp_tar, Path(td))
        for fn, path in sorted(files.items()):
            if not fn.endswith(".deb"):
                continue
            meta_name = fn.rsplit("_", 1)[0] + ".json"  # foo_1.2.3_armhf.deb -> foo_1.2.3.json
            if meta_name not in files:
                die(f"missing per-deb manifest {meta_name} for {fn}")
            meta = json.loads(files[meta_name].read_text())
            blob = path.read_bytes()
            if sha512_b64(blob) != meta["sha512"] or len(blob) != meta["size"]:
                die(f"per-deb sha512/size mismatch for {fn}")
            (pool_dir / fn).write_bytes(blob)
            debs.append({
                "package": fn.split("_", 1)[0],
                "filename": fn,
                "size": len(blob),
                "sha256": sha256_hex(blob),
                "sha512_b64": meta["sha512"],
            })
            print(f"    deb ok: {fn}")
    if not debs:
        die("no debs found in tarball")

    entry_list[:] = [v for v in entry_list if v["version"] != version]
    entry_list.insert(0, {
        "version": version,
        "tarball_url": tarball_url,
        "tarball_size": latest["size"],
        "tarball_sha512_b64": latest["sha512"],
        "debs": debs,
    })
    dropped = entry_list[KEEP_VERSIONS:]
    entry_list[:] = entry_list[:KEEP_VERSIONS]
    referenced = {d["filename"] for v in entry_list for d in v["debs"]}
    for v in dropped:
        for d in v["debs"]:
            if d["filename"] not in referenced:
                (pool_dir / d["filename"]).unlink(missing_ok=True)
                print(f"    pruned {d['filename']}")
    save_manifest(manifest)
    print(f"==> manifest updated ({len(entry_list)} versions kept)")


def deb_control(path):
    """Return the control stanza of a .deb, via dpkg-deb or a pure-Python fallback."""
    if shutil.which("dpkg-deb"):
        out = subprocess.run(["dpkg-deb", "--field", str(path)], check=True,
                             capture_output=True, text=True).stdout
        return out.rstrip("\n")
    # .deb is an ar(1) archive: 8-byte magic, then 60-byte member headers.
    blob = path.read_bytes()
    if blob[:8] != b"!<arch>\n":
        die(f"{path} is not an ar archive")
    off = 8
    while off + 60 <= len(blob):
        name = blob[off:off + 16].decode().strip()
        size = int(blob[off + 48:off + 58].decode().strip())
        data = blob[off + 60:off + 60 + size]
        if name.rstrip("/").startswith("control.tar"):
            import io
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for member in ("./control", "control"):
                    try:
                        return tf.extractfile(member).read().decode().rstrip("\n")
                    except KeyError:
                        continue
            die(f"control file not found inside {name} of {path}")
        off += 60 + size + (size % 2)
    die(f"control.tar not found in {path} (zstd-compressed control needs dpkg-deb installed)")


def build_packages(suite, entry_list):
    stanzas = []
    for v in entry_list:
        for d in v["debs"]:
            deb = CACHE / "pool" / suite / d["filename"]
            if not deb.exists():
                die(f"{deb} missing from cache — run import/fetch first")
            blob = deb.read_bytes()
            if sha256_hex(blob) != d["sha256"]:
                die(f"cache corruption: {d['filename']} sha256 mismatch")
            stanza = deb_control(deb)
            stanza += f"\nFilename: pool/{suite}/{d['filename']}"
            stanza += f"\nSize: {d['size']}"
            stanza += f"\nMD5sum: {hashlib.md5(blob).hexdigest()}"
            stanza += f"\nSHA256: {d['sha256']}"
            stanza += f"\nSHA512: {hashlib.sha512(blob).hexdigest()}"
            stanzas.append(stanza)
    return "\n\n".join(stanzas) + "\n"


def gzip_bytes(data):
    import io
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", filename="", mtime=0) as gz:
        gz.write(data)
    return buf.getvalue()


def cmd_build(args):
    manifest = load_manifest()
    if not manifest["suites"]:
        die("empty manifest — nothing to build")
    for suite, sdata in manifest["suites"].items():
        cfg = SUITES[suite]
        bin_dir = DISTS / suite / "main" / f"binary-{cfg['arch']}"
        bin_dir.mkdir(parents=True, exist_ok=True)
        packages = build_packages(suite, sdata["versions"]).encode()
        (bin_dir / "Packages").write_bytes(packages)
        (bin_dir / "Packages.gz").write_bytes(gzip_bytes(packages))

        rel_files = [f"main/binary-{cfg['arch']}/Packages", f"main/binary-{cfg['arch']}/Packages.gz"]
        lines = [
            "Origin: Sipeed",
            "Label: Sipeed",
            f"Suite: {suite}",
            f"Codename: {suite}",
            f"Architectures: {cfg['arch']}",
            "Components: main",
            f"Description: Sipeed {suite} package repository",
            f"Date: {formatdate(usegmt=True)}",
        ]
        for algo, fn_hash in (("SHA256", hashlib.sha256), ("SHA512", hashlib.sha512)):
            lines.append(f"{algo}:")
            for rel in rel_files:
                blob = (DISTS / suite / rel).read_bytes()
                lines.append(f" {fn_hash(blob).hexdigest()} {len(blob)} {rel}")
        release = "\n".join(lines) + "\n"
        release_path = DISTS / suite / "Release"
        release_path.write_text(release)
        print(f"==> {suite}: Packages ({len(packages)} B), Release written")

        if not args.no_sign:
            # In CI the passphrase arrives via APT_SIGNING_PASSPHRASE and gpg runs in
            # loopback mode; locally it is absent and pinentry prompts interactively.
            passphrase = os.environ.get("APT_SIGNING_PASSPHRASE")
            gpg = ["gpg", "--batch", "--yes"]
            if passphrase is not None:
                gpg += ["--pinentry-mode", "loopback", "--passphrase-fd", "0"]
            if args.gnupghome:
                gpg += ["--homedir", args.gnupghome]
            if args.key:
                gpg += ["-u", args.key]
            stdin = passphrase.encode() if passphrase is not None else None
            subprocess.run(gpg + ["--clearsign", "-o", str(DISTS / suite / "InRelease"),
                                  str(release_path)], check=True, input=stdin)
            subprocess.run(gpg + ["--armor", "--detach-sign", "-o",
                                  str(DISTS / suite / "Release.gpg"), str(release_path)],
                           check=True, input=stdin)
            print(f"==> {suite}: InRelease + Release.gpg signed")
        else:
            print(f"==> {suite}: NOT signed (--no-sign)")


def cmd_fetch(args):
    manifest = load_manifest()
    out = Path(args.out)
    for suite, sdata in manifest["suites"].items():
        pool_dir = out / "pool" / suite
        pool_dir.mkdir(parents=True, exist_ok=True)
        cache_pool = CACHE / "pool" / suite
        cache_pool.mkdir(parents=True, exist_ok=True)
        for v in sdata["versions"]:
            data = fetch_url(v["tarball_url"])
            if sha512_b64(data) != v["tarball_sha512_b64"] or len(data) != v["tarball_size"]:
                die(f"tarball verification failed: {v['tarball_url']}")
            with tempfile.TemporaryDirectory() as td:
                tmp_tar = Path(td) / "t.tar.gz"
                tmp_tar.write_bytes(data)
                files = safe_extract_debs(tmp_tar, Path(td))
                for d in v["debs"]:
                    blob = files[d["filename"]].read_bytes()
                    if sha256_hex(blob) != d["sha256"] or len(blob) != d["size"]:
                        die(f"deb verification failed: {d['filename']}")
                    (pool_dir / d["filename"]).write_bytes(blob)
                    (cache_pool / d["filename"]).write_bytes(blob)
            print(f"==> {suite} {v['version']}: {len(v['debs'])} debs verified")
    if DISTS.exists():
        shutil.copytree(DISTS, out / "dists", dirs_exist_ok=True)
    for kf in KEYRING_FILES:
        if (ROOT / kf).exists():
            shutil.copy2(ROOT / kf, out / kf)
    print(f"==> site assembled at {out}")


def cmd_verify_keyring(args):
    out = subprocess.run(["gpg", "--list-packets", args.file], check=True,
                         capture_output=True, text=True).stdout
    if "secret" in out.lower():
        die(f"{args.file} contains PRIVATE key material — never publish this file")
    print(f"OK: {args.file} contains public key material only")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    pi = sub.add_parser("import")
    pi.add_argument("--suite", required=True, choices=SUITES)
    pi.add_argument("--channel", default="stable", choices=["stable", "preview"])
    pi.set_defaults(func=cmd_import)
    pb = sub.add_parser("build")
    pb.add_argument("--no-sign", action="store_true")
    pb.add_argument("--key")
    pb.add_argument("--gnupghome")
    pb.set_defaults(func=cmd_build)
    pf = sub.add_parser("fetch")
    pf.add_argument("--out", required=True)
    pf.set_defaults(func=cmd_fetch)
    pv = sub.add_parser("verify-keyring")
    pv.add_argument("file")
    pv.set_defaults(func=cmd_verify_keyring)
    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
