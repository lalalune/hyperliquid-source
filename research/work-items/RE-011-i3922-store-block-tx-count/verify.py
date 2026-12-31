#!/usr/bin/env python3
'''Verify node 115 FDE 0x2a0c2d0 (evm_rpc/src/evm_store.rs:225, the block transaction-count
store future) against a clean-room rustc 1.95.0 ThinLTO rebuild (Refs 3922). MIT.

Default / --self-test: offline checks on committed bytes (no build).
--rebuild: rebuild harness/ in a temporary target dir and require the body and its
relocation symbols to equal the committed bodies.bin / records.json.'''
import argparse, glob, hashlib, json, os, re, shutil, struct, subprocess, sys, tempfile
from pathlib import Path
PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / 'artifacts' / 'node' / '115' / 'hl-node'
sys.path.insert(0, str(ROOT / 'tools'))
sys.path.insert(0, str(ROOT / 'research' / 'work-items' / 'RE-002-node115-std-census'))
from byte_progress import compare  # noqa: E402
from elf_index import sections  # noqa: E402
BINARY_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x2A0C2D0, 0x2A0C919
SYMBOL_KEY = '_ZN5mybin14block_tx_count28_' + chr(36) + 'u7b' + chr(36) + chr(36) + 'u7b' + chr(36) + 'closure'
CALLERS = [0x2A2901C, 0x2A2954B]
LOCATION_VA = 0x6445028
LOCATION_FILE = b'evm_rpc/src/evm_store.rs'
LOCATION_LINE, LOCATION_COL = 225, 31
JUMP_TABLE_VA = 0x6012CC
JUMP_TABLE_OFFSETS = [0x2E, 0x50E, 0x501, 0xA2]


def _strict_object_pairs_219_0004(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def check(cond, msg):
    if not cond:
        print('FAIL: ' + msg)
        sys.exit(1)


def va_bytes(data, secs, va, n):
    for s in secs:
        if s['address'] and s['address'] <= va < s['address'] + s['size']:
            off = s['offset'] + va - s['address']
            return data[off:off + n]
    raise KeyError(hex(va))


def self_test():
    data = BINARY.read_bytes()
    check(hashlib.sha256(data).hexdigest() == BINARY_SHA256, 'binary sha256')
    secs = sections(data)
    rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'), object_pairs_hook=_strict_object_pairs_219_0004)
    r = rec['records'][0]
    check((r['start'], r['end']) == (START, END), 'extent')
    tgt = va_bytes(data, secs, START, END - START)
    src = (PACKET / 'bodies.bin').read_bytes()[r['source_offset']:r['source_offset'] + r['size']]
    check(len(src) == len(tgt) == END - START == 1609, 'length')
    check(hashlib.sha256(tgt).hexdigest() == r['target_body_sha256'], 'target sha')
    check(hashlib.sha256(src).hexdigest() == r['source_body_sha256'], 'source sha')
    c = compare(src, tgt, r['relocations'])
    check(c['relocation_qualified'] and not c['non_relocation_difference_offsets'], 'relocation-qualified')
    check(c['raw_equal_bytes'] == r['raw_equal_bytes'], 'raw equal count')
    keep = set()
    for x in r['relocations']:
        keep.update(range(x['offset'], x['offset'] + x['width']))
    for pos in (min(i for i in range(len(src)) if i not in keep), max(i for i in range(len(src)) if i not in keep)):
        flip = bytearray(src)
        flip[pos] ^= 0xFF
        check(not compare(bytes(flip), tgt, r['relocations'])['relocation_qualified'], 'negative flip %d' % pos)
    check(not compare(src, tgt, [])['relocation_qualified'], 'negative unmasked')
    print('window %s..%s %d B raw_equal %d relocations %d non_relocation_diffs 0' % (hex(START), hex(END), len(tgt), c['raw_equal_bytes'], len(r['relocations'])))
    by_sym, by_dest = {}, {}
    for m in r['relocation_map']:
        disp = struct.unpack_from('<i', tgt, m['offset'])[0]
        dest = START + m['offset'] + 4 + disp
        check(hex(dest) == m['target_destination'], 'destination at +%d' % m['offset'])
        by_sym.setdefault(m['symbol'], set()).add(dest)
        by_dest.setdefault(dest, set()).add(m['symbol'])
    check(sorted(x['offset'] for x in r['relocation_map']) == sorted(x['offset'] for x in r['relocations']), 'map covers relocations')
    check(all(len(v) == 1 for v in by_sym.values()) and all(len(v) == 1 for v in by_dest.values()), 'relocation symbol/destination bijection')
    print('relocation map: %d fields, %d candidate symbols, %d #115 destinations, one-to-one' % (len(r['relocation_map']), len(by_sym), len(by_dest)))
    gba = [d for s, v in by_sym.items() for d in v if 'get_block_at' in s]
    check(gba == [0x2A0BF50], 'get_block_at callee is FDE 0x2a0bf50')
    check(any('.data.rel.ro' in s for s in by_dest.get(LOCATION_VA, ())), 'location relocation')
    loc = va_bytes(data, secs, LOCATION_VA, 24)
    check(struct.unpack_from('<QII', loc, 8) == (len(LOCATION_FILE), LOCATION_LINE, LOCATION_COL), 'Location len/line/col')
    rela = [s for s in secs if s['name'] == '.rela.dyn'][0]
    rd = data[rela['offset']:rela['offset'] + rela['size']]
    ptr = [struct.unpack_from('<QQq', rd, i)[2] for i in range(0, len(rd), 24) if struct.unpack_from('<Q', rd, i)[0] == LOCATION_VA]
    check(len(ptr) == 1 and va_bytes(data, secs, ptr[0], len(LOCATION_FILE)) == LOCATION_FILE, 'Location file pointer (R_X86_64_RELATIVE)')
    print('Location %s: %s:%d:%d' % (hex(LOCATION_VA), LOCATION_FILE.decode(), LOCATION_LINE, LOCATION_COL))
    jt = va_bytes(data, secs, JUMP_TABLE_VA, 16)
    offs = [JUMP_TABLE_VA + struct.unpack_from('<i', jt, 4 * i)[0] - START for i in range(4)]
    check(offs == JUMP_TABLE_OFFSETS == r['jump_table']['candidate_block_offsets'], 'state jump table %s' % [hex(x) for x in offs])
    print('state jump table %s: 4 entries equal candidate .rodata PC32 targets %s' % (hex(JUMP_TABLE_VA), [hex(x) for x in offs]))
    for at in CALLERS:
        insn = va_bytes(data, secs, at, 5)
        check(insn[0] == 0xE8 and at + 5 + struct.unpack('<i', insn[1:])[0] == START, 'caller ' + hex(at))
    print('direct callers %s' % [hex(x) for x in CALLERS])
    print('PASS (SELF-TEST): 1/1 window relocation-qualified, 1609 B')


def build(harness, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    cmd = ['cargo', '+1.95.0', 'rustc', '-q', '--offline', '--locked', '-p', 'mybin', '--release', '--bin', 'mybin', '--', '-C', 'save-temps']
    subprocess.run(cmd, cwd=harness, env=env, check=True)
    from census import object_functions
    hits = []
    for o in sorted(glob.glob(str(Path(target_dir) / 'release' / 'deps' / 'mybin-*.rcgu.o'))):
        blob = open(o, 'rb').read()
        for syms, code, rels in object_functions(blob):
            if syms and syms[0].startswith(SYMBOL_KEY):
                hits.append((o, syms[0], code, rels))
    check(len(hits) == 1, 'exactly one candidate symbol')
    o, sym, code, rels = hits[0]
    out = subprocess.run(['objdump', '-r', '-j', '.text.' + sym, o], capture_output=True, text=True, check=True).stdout
    names = {int(a, 16): re.sub(r'[+-]0x[0-9a-f]+' + chr(36), '', n) for a, _t, n in re.findall(r'^([0-9a-f]{16}) (R_X86_64_\w+)\s+(\S+)', out, re.M)}
    return code, rels, names


def norm(s):
    return re.sub(r'17h[0-9a-f]{16}E', '', re.sub(r'::h[0-9a-f]{16}', '', s))


def rebuild():
    rec = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))['records'][0]
    with tempfile.TemporaryDirectory() as td:
        h = Path(td) / 'harness'
        shutil.copytree(PACKET / 'harness', h)
        code, rels, names = build(h, Path(td) / 'target')
    check(code == (PACKET / 'bodies.bin').read_bytes()[rec['source_offset']:rec['source_offset'] + rec['size']], 'rebuilt body equals bodies.bin')
    check([[o, t, a] for o, t, a in rels] == [[x['offset'], x['type'], x['addend']] for x in rec['relocations']], 'rebuilt relocations')
    want = {m['offset']: m['symbol'] for m in rec['relocation_map']}
    check({k: norm(v) for k, v in names.items()} == {k: norm(v) for k, v in want.items()}, 'rebuilt relocation symbols')
    print('PASS (REBUILD): body %d B and %d relocation symbols equal the committed candidate' % (len(code), len(names)))


if __name__ == '__main__':
    ap = argparse.ArgumentParser()
    ap.add_argument('--self-test', action='store_true')
    ap.add_argument('--rebuild', action='store_true')
    a = ap.parse_args()
    self_test()
    if a.rebuild:
        rebuild()
