#!/usr/bin/env python3
"""RE-004: compare the harness token/amount fold model with node 115 FDE 0x37bf640 (491 B). PARTIAL: not a match.

Usage: compare.py DEPS_DIR   (post-ThinLTO objects from: RUSTFLAGS='-C save-temps' cargo +1.95.0 build
       --release --target x86_64-unknown-linux-gnu --offline --locked --manifest-path <packet>/harness/Cargo.toml)
Prints sizes, raw-equal bytes, the tools/byte_progress relocation-qualified verdict, and a unified diff of
the two disassemblies with immediates/addresses masked (requires GNU objdump). Exit 0 always: this is a diagnostic.
"""
import difflib, importlib.util, re, subprocess, sys, tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = next(p for p in (HERE, *HERE.parents) if (p / 'tools/byte_progress.py').is_file())
sys.path.insert(0, str(ROOT / 'tools'))
spec = importlib.util.spec_from_file_location('census', ROOT / 'research/work-items/RE-004-i3908-spot-meta-and-px-diff/census.py')
census = importlib.util.module_from_spec(spec); spec.loader.exec_module(census)
from byte_progress import compare

TARGETS = [(0x37bf640, 0x37bf82b)]
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


def disasm(body, va):
    with tempfile.NamedTemporaryFile(suffix='.bin') as f:
        f.write(body); f.flush()
        out = subprocess.run(['objdump', '-D', '-b', 'binary', '-mi386:x86-64', '-M', 'intel',
                              '--adjust-vma=%#x' % va, f.name], capture_output=True, text=True, check=True).stdout
    rows = []
    for line in out.splitlines():
        parts = line.split('\t')
        if len(parts) >= 3 and parts[2].strip():
            rows.append(re.sub(r'0x[0-9a-f]+', 'X', re.sub(r'\s+', ' ', parts[2].split('#')[0].strip())))
    return rows


def main():
    deps = Path(sys.argv[1])
    data = (ROOT / 'artifacts/node/115/hl-node').read_bytes()
    funcs = []
    for o in sorted(deps.glob('hl_tm_bin-*.o')):
        funcs += census.parse_obj_funcs(o)
    hits = [f for f in funcs if 'adapters..map..Map' in f['symbol'] and '4fold' in f['symbol']]
    if len(hits) != 1:
        print('expected one Map::fold body, found', len(hits)); return 1
    f = hits[0]
    print('symbol', f['symbol'])
    for start, end in TARGETS:
        tb = data[start - TEXT_VA + TEXT_OFF:end - TEXT_VA + TEXT_OFF]
        print('== target %#x compiled size' % start, f['size'], 'target size', len(tb))
        if len(f['body']) == len(tb):
            r = compare(f['body'], tb, f['relocations'])
            print('relocation_qualified', r['relocation_qualified'], 'raw_equal_bytes', r['raw_equal_bytes'],
                  'non_relocation_difference_bytes', len(r['non_relocation_difference_offsets']))
            print('non_relocation_difference_offsets', r['non_relocation_difference_offsets'])
        a, b = disasm(tb, start), disasm(f['body'], 0)
        print('instructions target', len(a), 'compiled', len(b))
        for line in difflib.unified_diff(a, b, 'target', 'compiled', n=1, lineterm=''):
            print(line)
    return 0


if __name__ == '__main__':
    sys.exit(main())
