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
            parts = line.split('  ', 1)
            if len(parts) != 2 or not parts[0] or not parts[1]:
                raise ValueError('export manifest entry is malformed: ' + line)
            digest, name = parts
            # One entry per file: a repeated name would duplicate its
            # row in the comparable digest, so two manifests listing
            # the same authenticated file once vs twice would compare
            # as different evidence for the same export.
            if name in seen:
                raise ValueError('export manifest entry is duplicated: ' + name)
            seen.add(name)
            target = (path.parent / name).resolve()
            if not target.is_relative_to(path.parent.resolve()):
                raise ValueError('export manifest entry escapes its directory: ' + name)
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
