"""Optional historical or live review, kept separate from deterministic replay."""
import json
from pathlib import Path
import subprocess
import sys

base = '08e782023b18634e8586235b0457bd5b641c9e5c'
checked = '81c2cd1ca70fb5a73e6bc1c83bfb6599384b1445'
sha = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
spans = [(0x4210fa0, 0x42114d1), (0x2a1dd50, 0x2a1eb71),
         (0x4fb8990, 0x4fb97b1), (0x4fb7b60, 0x4fb8981)]


def inspect(commit):
    if commit:
        git = subprocess.Popen(['git', 'cat-file', '--batch'], stdin=subprocess.PIPE, stdout=subprocess.PIPE)

    def load(path):
        if not commit:
            return json.loads(Path(path).read_bytes())
        git.stdin.write(f'{commit}:{path}\n'.encode())
        git.stdin.flush()
        _, kind, size = git.stdout.readline().split()
        assert kind == b'blob'
        data = git.stdout.read(int(size))
        assert git.stdout.read(1) == b'\n'
        return json.loads(data)

    root = load('research/byte-windows.json')
    assert root['targets']['node115']['sha256'] == sha
    n = size = unmatched = 0
    hits = []
    for shard in [None, *root['shards']]:
        for r in (load(shard) if shard else root)['windows']:
            if r['target'] != 'node115':
                continue
            a, b = r['start'], r['end']
            if any(a < end and start < b for start, end in spans):
                hits.append([r['id'], hex(a), hex(b)])
            if r['component'] == 'action-dispatch' and not r.get('dependency'):
                n += 1
                size += b-a
                unmatched += int(r.get('comparison_mode') == 'extent-mismatch')
    if commit:
        git.stdin.close()
        assert git.wait() == 0
    print(commit or 'working-tree', 'shards', len(root['shards']), 'first-party rows', n,
          'target bytes', size, 'extent mismatches', unmatched, 'intersections', hits)
    if commit:
        assert not hits


if __name__ == '__main__':
    if sys.argv[1:] == ['--live']:
        inspect(None)
    else:
        assert not sys.argv[1:]
        print('node115', sha)
        for revision in (base, checked):
            inspect(revision)
