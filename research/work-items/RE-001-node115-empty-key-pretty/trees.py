"""Auxiliary comparison only. No registration of out-of-lane tree steps."""
import json
from pathlib import Path
import subprocess
import sys
from census import ROOT, pair, sha, require, compare
import unwind_compare_115 as unwind

BASE = ROOT / 'research/work-items/RE-011-node115-bridge-identity-batch-22'


def build(work):
    # Keep the original Cargo path dependency relative to a scratch probe.
    q = work.resolve() / 'quorum'
    require(q.parents[2] == ROOT and q.parents[1].name == 'work', 'use work/<fresh-directory>')
    q.mkdir(parents=True)
    for name in ('Cargo.toml', 'Cargo.lock'):
        (q / name).write_bytes((BASE / name).read_bytes())
    src = (BASE / 'probe.rs').read_text()
    require(src.count('Signature([u64; 9])') == 1, "quorum probe changed")
    src = src.replace('Signature', 'Stamp').replace('[u64; 9]', '[u32; 3]')
    src = src.replace('CHECK_SIGNATURES', 'CHECK_STAMPS').replace(
        '72 bytes in the signature tracker', '12 bytes in the stride witness')
    (q / 'probe.rs').write_text(src)
    subprocess.run(['cargo', '+1.95.0', 'rustc', '--release', '--locked', '--offline',
                    '--manifest-path', q / 'Cargo.toml', '--target-dir', q / 'target',
                    '--lib', '--', '-C', 'save-temps', '-C', 'link-arg=-Wl,--unresolved-symbols=ignore-all',
                    '-Ccodegen-units=5'], check=True, cwd=ROOT)
    return q


def check(q):
    t = pair.Target()
    image = unwind.Image(t.b, unwind.TARGET_NAMES)
    print(pair.SHA, sha((q / 'probe.rs').read_bytes()), sha((q / 'Cargo.lock').read_bytes()))
    rows = {}
    for f in (q / 'target/release/deps').glob('quorum_check_probe.*rcgu.o'):
        raw = f.read_bytes()
        obj = pair.Object(raw)
        for sym, body, rels in obj.functions():
            n = len(body)
            if 'btree' not in sym or '4next' not in sym or n not in (316, 276):
                continue
            a, step = {316: (0x37cd3f0, 0x35c1da0), 276: (0x37c9b00, 0x35c1cf0)}[n]
            require(a not in rows and t.fde[a] == a+n, 'tree bounds')
            fields = [dict(offset=o, kind=k, addend=d, width=4) for o, k, d, s in rels]
            require([f['kind'] for f in fields] == [2, 9, 4, 4, 2, 9] and
                    all(f['addend'] == -4 for f in fields), 'fields')
            dests = [t.dest(a, r) for r in fields]
            require(dests == [0x646aa60, 0x64df830, step, 0x34affe0, 0x646ebd8, 0x64df830], 'edges')
            target = t.read(a, n)
            result = compare(body, target, fields)
            require(result['relocation_qualified'], 'iterator body')
            require(not compare(body, target, fields[1:])['relocation_qualified'], 'omitted field')
            frames = unwind.Object(raw)
            frame, = [frames.frame(sec, off) for _, sec, off, size in frames.functions()
                      if size == n and frames.body(sec, off, size)[0] == body]
            reason = unwind.cause(frame, image.frame(a))
            require(reason == "equal", "iterator unwind")
            rows[a] = dict(start=hex(a), end=hex(a+n), source_hex=body.hex(), symbol=sym,
                           relocations=rels, destinations=[hex(d) for d in dests],
                           target_sha256=sha(target), comparison=result, unwind=reason)
    require(len(rows) == 2, 'missing tree')
    print(json.dumps([rows[a] for a in sorted(rows)], indent=2, sort_keys=True))


if __name__ == '__main__':
    check(build(Path(sys.argv[1])))
