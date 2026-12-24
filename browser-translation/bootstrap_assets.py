#!/usr/bin/env python3
"""Reproducibly install Openaige's pinned, public English-to-Chinese browser assets.

No accounts, credentials, server inference, mail content, external translation APIs,
package managers, or model registries are used. Only immutable static artifacts are
downloaded. All bytes are checked against STATIC-MANIFEST.json before installation.
"""
import argparse
import hashlib
import json
import os
import pathlib
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

HERE = pathlib.Path(__file__).resolve().parent
ROOT = "https://storage.googleapis.com/moz-fx-translations-data--303e-prod-translations-data/models/en-zh/cjk_split_vocab_e3B-g-FeQSyTW33DUj2Btw/exported/"
DEMO = "https://raw.githubusercontent.com/mozilla/translate/14fdf57e323e532c3e11c75618e676c96d93df00/js/"
LOCAL = frozenset(("worker.js", "engine.js", "LICENSE-MPL-2.0.txt", "THIRD-PARTY-NOTICES.txt"))
URLS = {
    "bergamot-translator-worker.wasm": DEMO + "bergamot-translator-worker.wasm",
    "model.enzh.intgemm.alphas.bin.gz": ROOT + "model.enzh.intgemm.alphas.bin.gz",
    "lex.50.50.enzh.s2t.bin.gz": ROOT + "lex.50.50.enzh.s2t.bin.gz",
    "srcvocab.enzh.spm.gz": ROOT + "srcvocab.enzh.spm.gz",
    "trgvocab.enzh.spm.gz": ROOT + "trgvocab.enzh.spm.gz",
}
ALLOWED_HOSTS = frozenset(("storage.googleapis.com", "raw.githubusercontent.com"))
CHUNK = 1024 * 1024


def load_manifest():
    data = json.loads((HERE / "STATIC-MANIFEST.json").read_text(encoding="utf-8"))
    if not isinstance(data, dict) or set(data) != LOCAL | set(URLS):
        raise ValueError("unexpected asset manifest")
    for name, value in data.items():
        if (pathlib.PurePath(name).name != name or not isinstance(value, dict)
                or set(value) != {"size", "sha256"} or type(value["size"]) is not int
                or not 0 < value["size"] <= 64 * 1024 * 1024
                or not re.fullmatch(r"[0-9a-f]{64}", value["sha256"])):
            raise ValueError("invalid manifest entry")
    return data


def stream_verified(source, target, meta):
    expected = meta["size"]
    h = hashlib.sha256()
    n = 0
    with target.open("xb") as out:
        while True:
            chunk = source.read(min(CHUNK, expected - n + 1))
            if not chunk:
                break
            n += len(chunk)
            if n > expected:
                raise ValueError(f"asset larger than pinned size: {target.name}")
            h.update(chunk)
            out.write(chunk)
        out.flush()
        os.fsync(out.fileno())
    if n != expected or h.hexdigest() != meta["sha256"]:
        raise ValueError(f"asset failed SHA-256 or size: {target.name}")


def verify(path, manifest):
    if not path.is_dir():
        raise ValueError(f"asset directory does not exist: {path}")
    names = {p.name for p in path.iterdir()}
    if names != set(manifest):
        raise ValueError("asset directory must contain exactly the nine manifest files")
    for name, meta in sorted(manifest.items()):
        file = path / name
        if file.is_symlink() or not file.is_file() or file.stat().st_size != meta["size"]:
            raise ValueError(f"asset size/type mismatch: {name}")
        h = hashlib.sha256()
        with file.open("rb") as source:
            for b in iter(lambda: source.read(CHUNK), b""):
                h.update(b)
        if h.hexdigest() != meta["sha256"]:
            raise ValueError(f"asset digest mismatch: {name}")
        print(f"VERIFIED {name} {meta['size']} {meta['sha256']}")


class NoRedirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect not permitted", headers, fp)


def download(name, target, meta):
    url = URLS[name]
    parts = urllib.parse.urlsplit(url)
    if (parts.scheme != "https" or parts.hostname not in ALLOWED_HOSTS or parts.username
            or parts.password or parts.query or parts.fragment or parts.port is not None):
        raise ValueError("unexpected pinned URL")
    # No credentials, cookies or message data; never follow a redirect to another origin.
    request = urllib.request.Request(url, method="GET",
        headers={"User-Agent": "Openaige-Mail-static-bootstrap/1", "Accept-Encoding": "identity"})
    opener = urllib.request.build_opener(NoRedirects())
    with opener.open(request, timeout=120) as response:
        length = response.headers.get("Content-Length")
        if response.status != 200 or response.geturl() != url:
            raise ValueError(f"unexpected HTTP response for {name}")
        if length is not None and int(length) != meta["size"]:
            raise ValueError(f"HTTP size mismatch for {name}")
        stream_verified(response, target, meta)


def install(output, local_source, manifest):
    if output.exists():
        # Preserve any existing files, including changed versions. Check only; never overwrite.
        verify(output, manifest)
        print("Already installed, byte-for-byte verified.")
        return
    output.parent.mkdir(parents=True, exist_ok=True)
    # Stage under target parent; no incomplete directory is exposed as the output.
    with tempfile.TemporaryDirectory(prefix=".oa-static-stage-", dir=output.parent) as td:
        staged = pathlib.Path(td) / "assets"
        staged.mkdir()
        for name, meta in sorted(manifest.items()):
            target = staged / name
            if name in LOCAL:
                src = HERE.parent / "assets" / "oa-translation-v1" / name
                if src.is_symlink() or not src.is_file():
                    raise ValueError(f"missing vendored static source: {name}")
                with src.open("rb") as stream:
                    stream_verified(stream, target, meta)
            elif local_source is not None:
                src = local_source / name
                if src.is_symlink() or not src.is_file():
                    raise ValueError(f"missing local pinned asset: {name}")
                with src.open("rb") as stream:
                    stream_verified(stream, target, meta)
            else:
                print(f"Downloading public fixed asset: {name}", flush=True)
                download(name, target, meta)
        verify(staged, manifest)
        if output.exists():
            raise ValueError("output appeared during installation; not overwritten")
        staged.rename(output)
    print(f"Installed exactly nine verified static files: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=pathlib.Path,
        help="Exact versioned asset directory, e.g. /tmp/static/assets/oa-translation-v1")
    parser.add_argument("--from-assets", type=pathlib.Path,
        help="Optional verified local asset directory; no network is used")
    parser.add_argument("--verify-only", action="store_true",
        help="Verify an existing exact asset directory; never downloads or changes it")
    args = parser.parse_args()
    try:
        manifest = load_manifest()
        output = args.output.absolute()
        if args.verify_only:
            verify(output, manifest)
        else:
            install(output, args.from_assets, manifest)
        return 0
    except (OSError, ValueError, urllib.error.URLError) as error:
        print(f"Static asset preparation failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
