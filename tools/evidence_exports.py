"""Compare reproduced exports without treating their local filename as evidence.

The original bytes and manifest digests remain intact. Only the filename in
objdump's file-format header is normalized; formats, instructions and operands
remain exact. Manifests are authenticated before deriving comparable digests.
"""
import hashlib
from pathlib import Path
import re


def comparable_export(path):
    path = Path(path)
    raw = path.read_bytes()
    if path.name == 'MANIFEST.sha256':
        rows = []
        seen = set()
        for line in raw.decode().splitlines():
            # Only the canonical '<sha256>  <relative name>' row is
            # evidence. Splitting on the first double space instead
            # crashed with an unpack error on blank/binary-mode rows,
            # read a three-space row as a leading-space filename, and
            # let directory, empty and absolute entries through to
            # IsADirectoryError or a comparable row carrying the local
            # absolute path this module exists to normalize away.
            match = re.fullmatch(r'([0-9a-f]{64})  (\S.*)', line)
            if match is None or Path(match.group(2)).is_absolute():
                raise ValueError('malformed export manifest entry: ' + line)
            digest, name = match.groups()
            target = (path.parent / name).resolve()
            if not target.is_relative_to(path.parent.resolve()):
                raise ValueError('export manifest entry escapes its directory: ' + name)
            if target in seen:
                raise ValueError('duplicate export manifest entry: ' + name)
            seen.add(target)
            if not target.is_file():
                raise ValueError(
                    'export manifest entry is not a regular file: ' + name)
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
