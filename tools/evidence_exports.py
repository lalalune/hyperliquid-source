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
            if '  ' not in line:
                raise ValueError('export manifest entry is malformed: ' + line)
            digest, name = line.split('  ', 1)
            target = (path.parent / name).resolve()
            if not target.is_relative_to(path.parent.resolve()):
                raise ValueError('export manifest entry escapes its directory: ' + name)
            # One file listed twice (including under an alias spelling such
            # as './body.txt') authenticates nothing extra and can mask a
            # missing second entry; verify_packets rejects duplicates too.
            if target in seen:
                raise ValueError('export manifest entry is duplicated: ' + name)
            seen.add(target)
            if not target.is_file():
                raise ValueError('export manifest entry is not a file: ' + name)
            if hashlib.sha256(target.read_bytes()).hexdigest() != digest:
                raise ValueError('export manifest digest mismatch: ' + name)
            normalized = comparable_export(target)
            rows.append(hashlib.sha256(normalized).hexdigest() + '  ' + name)
        if not rows:
            # An empty manifest authenticates no bytes, so two empty
            # manifests would compare equal whatever they should cover.
            raise ValueError('export manifest is empty: ' + path.name)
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
