"""Use the census registrar. Preserve the existing placement of every other row."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register


def main():
    if len(sys.argv) != 1:
        print("usage: register.py", file=sys.stderr)
        raise SystemExit(2)
    index = ROOT / 'research/byte-windows.json'
    shard = 'research/byte-windows/dep-vendored-crates-06.json'
    before = json.loads(index.read_text())
    if shard not in before['shards']:
        raise ValueError('missing owner shard')
    register(HERE)
    after = json.loads(index.read_text())
    row = after['windows'].pop()
    if (row['start'], row['component'], row.get('dependency')) != (0x3897e00, 'foundation', 'vendored-crates'):
        raise ValueError('unexpected census row')
    if before['windows'] != after['windows']:
        raise ValueError('inline entries changed')
    doc = json.loads((ROOT / shard).read_text())
    doc['windows'].append(row)
    (ROOT / shard).write_text(json.dumps(doc, separators=(',', ':'))+'\n')
    index.write_text(json.dumps(after, separators=(',', ':'), ensure_ascii=False)+'\n')


if __name__ == '__main__':
    main()
