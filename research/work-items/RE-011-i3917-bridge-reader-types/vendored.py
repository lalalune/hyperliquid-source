"""vendored.py MANIFEST|LIBRARY_FOLDER...: compare each vendored library of a build with the published archive in cargo's download cache.

Prints: library, SHA-256 of the archive, files equal, files that differ (all kinds), .rs files that differ or are missing.
"""
import hashlib
import re
import sys
import tarfile
from pathlib import Path


def compare(folder):
    name = Path(folder).name
    found = sorted(Path.home().glob('.cargo/registry/cache/*/%s.crate' % name))
    if not found:
        return [name, 'no archive', 0, [], []]
    there, digest = {}, hashlib.sha256(found[0].read_bytes()).hexdigest()
    with tarfile.open(found[0]) as t:
        for m in t:
            if m.isfile():
                there[m.name.split('/', 1)[1]] = t.extractfile(m).read()
    here = {str(p.relative_to(folder)): p.read_bytes() for p in sorted(Path(folder).rglob('*')) if p.is_file()}
    differ = sorted(k for k in here if k in there and here[k] != there[k])
    code = [k for k in differ if k.endswith('.rs')] + sorted(k for k in there if k.endswith('.rs') and k.startswith('src/') and k not in here)
    code += sorted(k for k in here if k.endswith('.rs') and k.startswith('src/') and k not in there)
    return [name, digest, sum(here[k] == there.get(k) for k in here), differ, code]


def main():
    bad = 0
    for manifest in sys.argv[1:]:
        base = Path(manifest).parent
        for path in [manifest] if Path(manifest).is_dir() else sorted(set(re.findall(r'path = "([^"]*vendor/[^"]*)"', Path(manifest).read_text()))):
            row = compare(Path(manifest) if Path(manifest).is_dir() else base / path)
            bad += bool(row[4]) or row[1] == 'no archive'
            print(*row)
    return bad > 0


if __name__ == '__main__':
    sys.exit(main())
