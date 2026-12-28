"""Compare reproduced exports without treating their local filename as evidence.

The original bytes and manifest digests remain intact. Only the filename in
objdump's file-format header is normalized; formats, instructions and operands
remain exact. Manifests are authenticated before deriving comparable digests.
"""
import hashlib
from pathlib import Path
import re

from artifacts import canonical_manifest_path, manifest_path_key
def _splitlines_strict(text, keepends=False):
    """splitlines() refusing exotic Unicode/byte line boundaries.

    Built-in str.splitlines() also breaks on \\v, \\f, \\x1c-\\x1e,
    \\x85, \\u2028 and \\u2029 (bytes.splitlines() on \\v, \\f,
    \\x1c-\\x1e and the raw byte \\x85), not only on \\n / \\r\\n.
    The evidence/manifest text split in this tool is canonical
    newline-delimited text, so one of those exotic boundaries inside
    a record silently splits it into two lines and shifts every
    line-based check that follows instead of failing. Reject them;
    canonical text (including \\r\\n and keepends) splits exactly as
    splitlines() split it.
    """
    if isinstance(text, str):
        exotic = "\v\f\x1c\x1d\x1e\x85\u2028\u2029"
        bad = [ch for ch in exotic if ch in text]
        if bad:
            raise ValueError(
                "text contains exotic line boundary %r; only canonical "
                "newlines are accepted" % bad[0])
        return text.splitlines(keepends)
    if isinstance(text, (bytes, bytearray)):
        raw = bytes(text)
        bad = [b for b in (0x0B, 0x0C, 0x1C, 0x1D, 0x1E, 0x85) if b in raw]
        if bad:
            raise ValueError(
                "bytes contain exotic line boundary 0x%02x; only "
                "canonical newlines are accepted" % bad[0])
        return raw.splitlines(keepends)
    return text.splitlines(keepends)




def comparable_export(path):
    path = Path(path)
    raw = path.read_bytes()
    if path.name == 'MANIFEST.sha256':
        try:
            text = raw.decode()
        except UnicodeDecodeError:
            raise ValueError('export manifest is not valid UTF-8') from None
        lines = _splitlines_strict(text)
        # An empty manifest authenticates nothing: two empty exports
        # would compare as the same evidence.
        if not lines:
            raise ValueError('export manifest is empty')
        rows = []
        seen = set()
        targets = set()
        for line in lines:
            parts = line.split('  ', 1)
            if len(parts) != 2 or not parts[1] or len(parts[0]) != 64 or any(
                    ch not in '0123456789abcdef' for ch in parts[0]):
                raise ValueError('export manifest entry is malformed: ' + line)
            digest, name = parts
            # One entry per file, under its one canonical spelling (the
            # identity artifacts.load_manifest enforces): a repeated or
            # respelled name would duplicate its row in the comparable
            # digest, so two manifests listing the same authenticated
            # file once vs twice would compare as different evidence
            # for the same export.
            try:
                canonical_manifest_path(name)
            except ValueError:
                segments = name.replace('\\', '/').split('/')
                if name.startswith(('/', '\\')) or '..' in segments:
                    raise ValueError(
                        'export manifest entry escapes its directory: '
                        + name) from None
                raise ValueError(
                    'export manifest entry is not a canonical path: '
                    + name) from None
            key = manifest_path_key(name)
            if key in seen:
                raise ValueError('export manifest entry is duplicated: ' + name)
            seen.add(key)
            target = (path.parent / name).resolve()
            if not target.is_relative_to(path.parent.resolve()):
                raise ValueError('export manifest entry escapes its directory: ' + name)
            if target == path.resolve():
                raise ValueError('export manifest entry lists itself: ' + name)
            if not target.is_file():
                raise ValueError('export manifest entry is not a file: ' + name)
            # A symlink alias is the same authenticated file under a
            # second name, so it duplicates the row just as a respelling
            # would.
            stat = target.stat()
            # A hardlink alias resolves to a different path, so the
            # resolve() self-check above misses it: a manifest listing
            # a hardlink to itself (e.g. sub/MANIFEST.sha256) slipped
            # through to the digest check and was misreported as a
            # digest mismatch instead of listing itself. Identity is
            # the inode, as with the duplicate check below.
            own = path.stat()
            if (stat.st_dev, stat.st_ino) == (own.st_dev, own.st_ino):
                raise ValueError('export manifest entry lists itself: ' + name)
            if (stat.st_dev, stat.st_ino) in targets:
                raise ValueError('export manifest entry is duplicated: ' + name)
            targets.add((stat.st_dev, stat.st_ino))
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise ValueError('export manifest digest mismatch: ' + name)
            normalized = comparable_export(target)
            rows.append(hashlib.sha256(normalized).hexdigest() + '  ' + name)
        return ('\n'.join(rows) + '\n').encode()
    if path.name.endswith('.objdump.txt'):
        # Only objdump's file-format headers carry the local filename: the
        # leading one, plus one per invocation when exports concatenate
        # several objdump runs. A header starts the file or follows a blank
        # line and ends at the BFD name, so other evidence lines stay
        # byte-exact even when they contain the same ': file format ' text.
        return re.sub(rb'(?m)(\A(?:\r?\n)*|\n\r?\n)[^\r\n]+'
                      rb'(?=: +file format \S+\r?$)',
                      rb'\g<1><binary>', raw)
    return raw
