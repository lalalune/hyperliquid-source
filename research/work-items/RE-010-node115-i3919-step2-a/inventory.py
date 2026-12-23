# SPDX-License-Identifier: MIT
"""Read-only #3919 overlap check. Main evidence stays bound to the original base."""
import json
import os
from pathlib import Path
import subprocess
import sys

BASE = '3cd8446c63d55ccd4a9908f5bf4388fc25984a79'
PC = 0x5b82340
HERE = Path(__file__).resolve().parent

def check(live=False):
    # Use one batch reader to avoid materializing registry files on disk.
    with subprocess.Popen(['git', 'cat-file', '--batch'], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, env=dict(os.environ, GIT_NO_LAZY_FETCH='1',
                                                           GIT_OPTIONAL_LOCKS='0')) as proc:
        def read(path):
            if live:
                return Path(path).read_bytes()
            proc.stdin.write(f'{BASE}:{path}\n'.encode())
            proc.stdin.flush()
            _, kind, size = proc.stdout.readline().split()
            assert kind == b'blob'
            data = proc.stdout.read(int(size))
            assert proc.stdout.read(1) == b'\n'
            return data
        main = json.loads(read('research/byte-windows.json'))
        count = 0
        hits = []
        for path in [None] + main['shards']:
            for row in (main if path is None else json.loads(read(path)))['windows']:
                if row['target'] == 'node115':
                    count += 1
                    if row['start'] < PC + 696 and PC < row['end']:
                        hits.append(row['id'])
        print('live' if live else BASE, 'shards', len(main['shards']), 'node115 rows', count,
              'collector overlaps', hits, flush=True)
        if not live:
            assert not hits
            old = read('src/exchange/src/question_settlement.rs')
            code = (HERE / 'collector.rs').read_bytes()
            start = code.index(b'    let to_settle:')
            assert old.count(code[start:code.index(b'.collect();', start)+11]) == 1
        proc.stdin.close()
        assert proc.wait() == 0

if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('need assertions')
    check('--live' in sys.argv)
