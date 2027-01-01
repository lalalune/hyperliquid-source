"""links.py ROOT TREE PACKET: link into TREE the packets that PACKET's scripts name, and those that they name (few links instead of all)"""
import os, re, sys
from pathlib import Path
root, tree, first = Path(sys.argv[1]) / 'research/work-items', Path(sys.argv[2]) / 'research/work-items', sys.argv[3]
seen, todo = {first}, [(first, 0)]
while todo:
    p, d = todo.pop(0)
    if not (root / p).is_dir(): continue
    if p != first and not (tree / p).exists(): os.symlink(root / p, tree / p)
    if d == 4: continue
    for f in sorted((root / p).rglob('*')):
        if (f.suffix in ('.sh', '.py', '.toml', '.patch') or f.name == 'cases.json') and f.is_file() and f.stat().st_size < 400000:
            for n in set(re.findall(r'RE-\d{3}-[A-Za-z0-9-]+', f.read_text(errors='replace'))):
                if n not in seen: seen.add(n); todo.append((n, d + 1))
