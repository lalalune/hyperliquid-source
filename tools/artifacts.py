#!/usr/bin/env python3
"""Checksum-locked artifact recovery and static signature verification."""
import argparse
import hashlib
import http.client
import json
import os
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unicodedata
import urllib.request
def _strip_strict(text, side="both"):
    """strip()/lstrip()/rstrip() refusing exotic whitespace padding.

    Built-in str.strip() with no argument also strips exotic Unicode
    whitespace -- \\v, \\f, \\x1c-\\x1f, \\x85, \\xa0, \\u1680,
    \\u2000-\\u200a, \\u2028, \\u2029, \\u202f, \\u205f and \\u3000
    (bytes.strip() also strips \\v and \\f) -- not only canonical
    space/tab/CR/LF. The evidence/manifest text trimmed in this tool
    is canonical ASCII text, so exotic padding around a record is
    silently eaten and the record is accepted as canonical instead
    of failing. Reject exotic whitespace in the padding being
    stripped; canonical text (and exotic characters in the interior,
    which strip() never touched) behaves exactly as strip() did.
    """
    if isinstance(text, str):
        exotic = ("\v\f\x1c\x1d\x1e\x1f\x85\xa0\u1680"
                  "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007"
                  "\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000")
        lead = text[:len(text) - len(text.lstrip())]
        tail = text[len(text.rstrip()):]
        padding = (lead if side in ("both", "left") else "") + \
            (tail if side in ("both", "right") else "")
        bad = [ch for ch in padding if ch in exotic]
        if bad:
            raise ValueError(
                "text is padded with exotic whitespace %r; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return text.lstrip(" \t\r\n")
        if side == "right":
            return text.rstrip(" \t\r\n")
        return text.strip(" \t\r\n")
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        lead = raw[:len(raw) - len(raw.lstrip())]
        tail = raw[len(raw.rstrip()):]
        padding = (lead if side in ("both", "left") else b"") + \
            (tail if side in ("both", "right") else b"")
        bad = [b for b in padding if b in (0x0B, 0x0C)]
        if bad:
            raise ValueError(
                "bytes are padded with exotic whitespace 0x%02x; only "
                "canonical space/tab/CR/LF padding is accepted" % bad[0])
        if side == "left":
            return raw.lstrip(b" \t\r\n")
        if side == "right":
            return raw.rstrip(b" \t\r\n")
        return raw.strip(b" \t\r\n")
    if side == "left":
        return text.lstrip()
    if side == "right":
        return text.rstrip()
    return text.strip()



ROOT = Path(__file__).resolve().parents[1]


def digest(path):
    h = hashlib.sha256()
    with Path(path).open('rb') as f:
        for block in iter(lambda: f.read(1024 * 1024), b''):
            h.update(block)
    return h.hexdigest()


def is_lfs_pointer(path, item):
    """True when path is the Git LFS v1 pointer for exactly this item."""
    if path.stat().st_size > 1024:
        return False
    lines = path.read_bytes().decode('ascii', 'replace').splitlines()
    return (lines[:1] == ['version https://git-lfs.github.com/spec/v1']
            and f"oid sha256:{item['sha256']}" in lines and f"size {item['size']}" in lines)


def check(path, item):
    path = Path(path)
    if type(item) is not dict or 'size' not in item or 'sha256' not in item:
        raise ValueError(f'Invalid artifact record: {path}')
    if not path.is_file():
        raise ValueError(f'Missing artifact: {path}')
    if path.stat().st_size != item['size'] or digest(path) != item['sha256']:
        if is_lfs_pointer(path, item):
            raise ValueError(f'Git LFS pointer, not the artifact: {path}; run git lfs pull')
        raise ValueError(f'Artifact size/SHA-256 mismatch: {path}')


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'Duplicate key in artifact manifest: {key}')
        result[key] = value
    return result


def canonical_manifest_path(relative):
    """Return the one canonical spelling of a manifest entry path.

    Both manifest readers (this module's provenance/artifacts.json and
    evidence_exports' MANIFEST.sha256) identify an entry by this spelling.
    Alternate spellings of one file -- './bin/node', 'bin//node',
    'bin/./node', 'bin/node/', a backslash or drive/ADS colon that only
    separates on Windows, a segment Windows strips trailing dots/spaces
    from -- are refused rather than normalized, so one file cannot enter
    a manifest twice under two names or slip past the signature pairing
    and item lookup that match entry paths exactly. A segment Windows
    cannot hold as a file at all -- a reserved device name ('CON',
    'bin/nul.txt', 'com1.log'), or one carrying a character Windows
    forbids in file names ('<', '>', '"', '|', '?', '*') -- is refused
    for the same reason: the entry names a regular file on POSIX but
    a device, or nothing, on a Windows checkout, so fetch/verify there
    would not touch the file the manifest pins. The returned path's
    POSIX spelling is the entry string itself.
    """
    if not isinstance(relative, str) or not relative:
        raise ValueError(f'Invalid manifest path: {relative!r}')
    if '\\' in relative or ':' in relative or any(
            ch in '<>"|?*' or ord(ch) < 0x20 or ord(ch) == 0x7f
            for ch in relative):
        raise ValueError(f'Invalid manifest path: {relative!r}')
    parts = relative.split('/')
    reserved = {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$'} | {
        f'{prefix}{digit}' for prefix in ('COM', 'LPT')
        for digit in '123456789'}
    if any(part in ('', '.', '..') or part != part.strip()
           or part != part.rstrip('.')
           or part.split('.')[0].rstrip(' .').upper() in reserved
           for part in parts):
        raise ValueError(f'Invalid manifest path: {relative!r}')
    return Path(*parts)


def manifest_path_key(relative):
    """Identity key for duplicate detection across entry spellings.

    Case-folded spellings are one file on a case-insensitive host, and
    NFC/NFD spellings are one file on a normalization-insensitive host,
    so both are duplicates there even though POSIX keeps them distinct.
    """
    return unicodedata.normalize(
        'NFC', canonical_manifest_path(relative).as_posix().casefold())


def _relative_artifact_path(relative):
    if not isinstance(relative, str) or not relative:
        raise ValueError(f'Invalid artifact path: {relative!r}')
    try:
        return canonical_manifest_path(relative)
    except ValueError:
        segments = relative.replace('\\', '/').split('/')
        if (relative.startswith(('/', '\\')) or '..' in segments
                or relative == '.'):
            raise ValueError(
                f'Artifact path escapes repository root: {relative}') from None
        raise ValueError(f'Invalid artifact path: {relative!r}') from None


def _contained_path(root, relative):
    """Join a manifest path to the root, refusing symlink escapes.

    The lexical check alone lets a symlinked parent directory (or a
    symlinked artifact file) redirect fetch/verify outside the
    repository: fetch wrote the recovered bytes wherever the link
    pointed, and verify authenticated bytes the repository does not
    hold. Resolve the join and require it to stay inside the resolved
    root, matching verify_imports. Links that stay inside the
    repository remain usable.
    """
    root = Path(root).resolve()
    candidate = root / _relative_artifact_path(relative)
    resolved = candidate.resolve()
    if resolved == root or not resolved.is_relative_to(root):
        raise ValueError(f'Artifact path escapes repository root: {relative}')
    return candidate


def load_manifest(root=ROOT):
    """Load artifact identities without ambiguous keys, paths or record shapes."""
    def reject_constant(name):
        raise ValueError(f'Invalid artifact manifest: {name} is not JSON')

    def finite_float(text):
        value = float(text)
        if value != value or value in (float('inf'), float('-inf')):
            raise ValueError(f'Invalid artifact manifest: {text} is not finite')
        return value

    manifest = json.loads(
        _contained_path(root, 'provenance/artifacts.json').read_text(encoding='utf-8'),
        object_pairs_hook=_unique_object, parse_constant=reject_constant,
        parse_float=finite_float)
    if not isinstance(manifest, dict) or not isinstance(manifest.get('files'), list):
        raise ValueError('Invalid artifact manifest')
    # Presence is main()'s gate; a fingerprint that is present must still
    # be an exact non-empty string, never a number or null that only
    # fails later as a fingerprint that matches no signature.
    if 'signing_fingerprint' in manifest and (
            not isinstance(manifest['signing_fingerprint'], str)
            or not manifest['signing_fingerprint']):
        raise ValueError('Invalid artifact manifest')
    if any(not isinstance(item, dict) or 'path' not in item for item in manifest['files']):
        raise ValueError('Invalid artifact record')
    for item in manifest['files']:
        missing = [key for key in ('size', 'sha256') if key not in item]
        if missing:
            raise ValueError(f"provenance/artifacts.json entry for {item['path']} is missing {', '.join(missing)}")
        # A null URL identifies a pinned input recoverable only from Git or LFS.
        if (type(item['size']) is not int or item['size'] < 0
                or not isinstance(item['sha256'], str)
                or len(item['sha256']) != 64
                or any(ch not in '0123456789abcdef' for ch in item['sha256'])
                or (item.get('recovery_url') is not None and not isinstance(item['recovery_url'], str))):
            raise ValueError('Invalid artifact record')
    for item in manifest['files']:
        _relative_artifact_path(item['path'])
    folded = [manifest_path_key(item['path']) for item in manifest['files']]
    if len(set(folded)) != len(folded):
        raise ValueError('Duplicate path in artifact manifest')
    return manifest


def manifest_item(root, relative):
    item = next((i for i in load_manifest(root)['files'] if i['path'] == relative), None)
    if item is None:
        raise ValueError(f'No provenance/artifacts.json entry for {relative}')
    _contained_path(root, item['path'])
    return item


def fetch_one(root, item):
    path = _contained_path(root, item['path'])
    if path.exists():
        check(path, item)
        return
    url = item.get('recovery_url')
    if not url:
        raise ValueError(f'No upstream recovery URL for {path}; run git lfs pull / git restore')
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    written = 0
    try:
        with tempfile.NamedTemporaryFile(dir=path.parent, suffix='.part', delete=False) as f:
            temp = Path(f.name)
            with urllib.request.urlopen(url, timeout=120) as response:
                for block in iter(lambda: response.read(1024 * 1024), b''):
                    if len(block) > item['size'] - written:
                        raise ValueError(f'Artifact exceeds manifest size: {path}')
                    f.write(block)
                    written += len(block)
        check(temp, item)
        temp.chmod(0o644)
        os.replace(temp, path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def fetch_all(root, manifest):
    """Try every item, so one unrecoverable file does not block the others."""
    failures = []
    for item in manifest['files']:
        try:
            fetch_one(root, item)
        except (OSError, ValueError, http.client.HTTPException) as error:
            failures.append(f"{item['path']}: {error}")
    if failures:
        raise ValueError('Not recovered by fetch:\n  ' + '\n  '.join(failures))


KEY = 'artifacts/keys/pub_key.asc'


def signature_pairs(manifest):
    """Derive detached-signature coverage from the artifact manifest itself.

    The manifest is the authority for the retained inputs, so an artifact added
    there must be verified without editing this module. A detached signature
    without its signed file, a binary artifact without a signature, or a
    manifest that records no signatures at all is an incomplete record and
    fails closed.
    """
    paths = {item['path'] for item in manifest['files']}
    pairs = sorted((path[:-4], path) for path in paths
                   if path.endswith('.asc') and path != KEY)
    for binary, signature in pairs:
        if binary not in paths:
            raise ValueError(f'Detached signature without a signed artifact: {signature}')
    unsigned = sorted(path for path in paths
                      if not path.endswith(('.asc', '.json')) and path + '.asc' not in paths)
    if unsigned:
        raise ValueError(f'Artifact without a detached signature: {unsigned[0]}')
    if not pairs:
        raise ValueError('Artifact manifest records no detached signatures')
    return pairs


def gpg_path(path):
    """Git's MSYS GPG needs the paths used by its own POSIX runtime."""
    if os.name != 'nt':
        return str(path)
    executable = shutil.which('gpg')
    converter = Path(executable).with_name('cygpath.exe') if executable else None
    if converter is None or not converter.is_file():
        return str(path)
    return _strip_strict(subprocess.check_output(
        [str(converter), '-u', '-a', str(path)], text=True, encoding='utf-8'))


def verify_signatures(root, manifest):
    fingerprint = manifest['signing_fingerprint']
    pairs = signature_pairs(manifest)
    with tempfile.TemporaryDirectory(prefix='hl-verify-') as home:
        # This workflow imports only a public verification key. It must not
        # require starting a secret-key agent or other helper in a sandbox.
        base = ['gpg', '--batch', '--no-options', '--no-autostart', '--homedir', gpg_path(home)]
        subprocess.run(base + ['--import', gpg_path(_contained_path(root, KEY))],
                       check=True, capture_output=True)
        for relative, signature in pairs:
            binary = _contained_path(root, relative)
            try:
                result = subprocess.run(base + ['--status-fd', '1', '--verify', gpg_path(_contained_path(root, signature)), gpg_path(binary)],
                                        check=True, capture_output=True, text=True, encoding='utf-8')
            except subprocess.CalledProcessError as error:
                lines = [line for line in _strip_strict(error.stderr or '').splitlines() if _strip_strict(line)]
                detail = next((line for line in lines if 'BADSIG' in line or 'BAD signature' in line),
                              lines[0] if lines else f'gpg exited {error.returncode}')
                raise ValueError(f'GPG verification failed: {relative}: {detail}') from None
            valid = [line.split() for line in result.stdout.splitlines()
                     if line.startswith('[GNUPG:] VALIDSIG ')]
            if not any(row[2] == fingerprint or row[-1] == fingerprint for row in valid):
                raise ValueError(f'Expected signing fingerprint not found: {relative}')
            for line in result.stdout.splitlines():
                fields = line.split()
                if len(fields) > 1 and fields[0] == '[GNUPG:]' and fields[1] in {
                        'REVKEYSIG', 'EXPKEYSIG', 'KEYEXPIRED', 'SIGEXPIRED'}:
                    raise ValueError(f'Signature is not currently valid: {relative}: {line}')
            print(f'Valid signature: {relative}')


PAIRS = [('artifacts/keys/pub_key.asc', 'upstream/node/pub_key.asc')]


def verify_pinned_pairs(root):
    """Compare retained artifacts with the pinned submodule copies."""
    for left, right in PAIRS:
        left_path = _contained_path(root, left)
        right_path = _contained_path(root, right)
        if not right_path.is_file():
            raise ValueError(f'Missing pinned reference: {right}; run git submodule update --init --recursive')
        if digest(left_path) != digest(right_path):
            raise ValueError(f'Pinned upstream mismatch: {left} != {right}')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command', choices=['verify', 'fetch'])
    args = parser.parse_args()
    manifest = load_manifest(ROOT)
    if args.command == 'fetch':
        fetch_all(ROOT, manifest)
    for item in manifest['files']:
        check(_contained_path(ROOT, item['path']), item)
        print(f"SHA-256 OK: {item['path']}")
    if 'signing_fingerprint' not in manifest:
        raise ValueError('Invalid artifact manifest')
    verify_signatures(ROOT, manifest)
    verify_pinned_pairs(ROOT)
    print('Pinned upstream binary, signature and public key match.')


if __name__ == '__main__':
    try:
        main()
    except (ValueError, OSError) as error:
        print(f'artifacts: {error}', file=sys.stderr)
        raise SystemExit(1)
