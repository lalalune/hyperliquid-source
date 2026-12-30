"""Use the census registrar. Preserve the existing placement of every other row."""
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from register_census_delta import register


def main():
    index = ROOT / 'research/byte-windows.json'
    shard = 'research/byte-windows/dep-vendored-crates-06.json'
    before = json.loads(index.read_text(encoding="utf-8"))
    if shard not in before['shards']:
        raise ValueError('missing owner shard')
    register(HERE)
    after = json.loads(index.read_text(encoding="utf-8"))
    row = after['windows'].pop()
    if (row['start'], row['component'], row.get('dependency')) != (0x3897e00, 'foundation', 'vendored-crates'):
        raise ValueError('unexpected census row')
    if before['windows'] != after['windows']:
        raise ValueError('inline entries changed')
    doc = json.loads((ROOT / shard).read_text(encoding="utf-8"))
    doc['windows'].append(row)
    (ROOT / shard).write_text(json.dumps(doc, separators=(',', ':'))+'\n', encoding="utf-8")
    index.write_text(json.dumps(after, separators=(',', ':'), ensure_ascii=False)+'\n', encoding="utf-8")


if __name__ == '__main__':
    main()
