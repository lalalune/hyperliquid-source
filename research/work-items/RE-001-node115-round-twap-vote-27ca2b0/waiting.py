"""RE-001 #3906. Check three JSON visitors and two nested waiting readers."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-008-alt-state-decoders'))
import census

spec = importlib.util.spec_from_file_location('maps', HERE.parent / 'RE-001-foundation-map-json/census.py')
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
v = m.v
START = 0x27cdd00
ROUND, VOTE = 0x27ca2b0, 0x27d57d0
EDGES = {
    ROUND: [0x1db9350, 0x1dbe580, 0x1e2bb70, 0x64e6848, 0x1d75420, 0x2447f90, 0x64df4a0,
            0x2da40b0, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x246e3a0,
            0x64df4c0, 0x277a6e0, 0x64df4c0, 0x246e3a0, 0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0],
    VOTE: [0x64df508, 0x1dc94b0, 0x64e66f0, 0x2305ec0, 0x64df4a0, 0x2d9a9f0, 0x5f7454, 0x2e322d0,
           0x277c620, 0x64df4c0, 0x2305ec0, 0x64df4a0, 0x63f0a50, 0x64df4c0, 0x277d9c0,
           0x63f0a50, 0x64df4c0],
    START: [0x1db9350, 0x285f6c0, 0x2d93eb0, 0x64e68c8, 0x1d75420, 0x2329a40, 0x64df4a0,
            0x2da5370, 0x5f7454, 0x2e322d0, 0x1d75420, 0x64229e8, 0x64df520, 0x64df4a0,
            0x63f0a50, 0x277cb40, 0x64df4c0, 0x277dbc0, 0x63f0a50, 0x64df4c0],
    0x279a000: [0x1db9350, 0x1dbe580, 0x1dba5d0, 0x64e66f8, 0x2d9f450, 0x64df4a0,
                0x5f7454, 0x2e322d0, 0x64df4a0, 0x63f0a50],
    0x27e3ec0: [0x1dd1c10, 0x64e66f8, 0x64df4a0, 0x2d9f450, 0x5f7454, 0x2e322d0,
                0x64df4a0, 0x63f0a50],
}
GOT = {**m.GOT, 0x64e6848: 0x43bbe20, 0x64e68c8: 0x43bbe90, 0x64e66f8: 0x43bbdb0}


def xrefs(t):
    with Path('artifacts/node/115/hl-node').open('rb') as f:
        elf = v.ELFFile(f)
        for sec, slot, kind, name in [('.rela.dyn', 0x64df508, 6, 'memcpy'),
                                      ('.rela.plt', 0x63f0a56+v.i32(t.read(0x63f0a50, 6), 2), 7, '_Unwind_Resume')]:
            r, = [r for r in elf.get_section_by_name(sec).iter_relocations() if r['r_offset'] == slot]
            if not (r['r_info_type'] == kind and r['r_addend'] == 0):
                raise AssertionError()
            if not (elf.get_section_by_name('.dynsym').get_symbol(r['r_info_sym']).name == name):
                raise AssertionError()
            print(hex(slot), name)
    for base, pc, dst in [
        (0x1f4a3a0, 0x1f4a654, 0x2d672f0), (0x1f4a3a0, 0x1f4a8a5, 0x2d672f0),
        (0x2d672f0, 0x2d67525, ROUND), (ROUND, 0x27ca3ed, 0x1e2bb70),
        (ROUND, 0x27ca57d, 0x2da40b0), (0x2d672f0, 0x2d673e1, 0x27e8f70),
        (0x1f48870, 0x1f48c11, 0x2d83530), (0x1f48870, 0x1f48edc, 0x2d83530),
        (0x2d83530, 0x2d83621, VOTE), (0x2d83530, 0x2d83765, 0x2799d90),
        (VOTE, 0x27d5857, 0x1dc94b0), (0x1dc94b0, 0x1dc965f, 0x1f38bd0),
        (0x1f38bd0, 0x1f38f13, 0x2d97000), (0x2d97000, 0x2d97235, 0x27cc670),
        (0x1f7ae10, 0x1f7b1d6, 0x2d7fbd0), (0x1f7ae10, 0x1f7bc60, 0x2d7fbd0),
        (0x2d7fbd0, 0x2d7fe05, START), (START, 0x27cde7d, 0x2d93eb0),
        (0x2d93eb0, 0x2d93fa1, 0x27e3ec0), (0x2d93eb0, 0x2d940e5, 0x279a000),
        (0x279a000, 0x279a0f4, 0x1dba5d0), (0x27e3ec0, 0x27e3f6f, 0x1dd1c10),
        (0x1dba5d0, 0x1dba65d, 0x1f1e190), (0x1dd1c10, 0x1dd1d7b, 0x1f1e190),
    ]:
        if not (base <= pc <= t.fde[base]-5 and dst in t.fde):
            raise AssertionError()
        if not (t.read(pc, 5) == b'\xe8' + struct.pack('<i', dst-pc-5)):
            raise AssertionError()
        print(hex(base), hex(pc), 'calls', hex(dst))
    if not (t.read(0x27d5830, 7) == bytes.fromhex('4969fe10010000')):
        raise AssertionError()
    if not (t.read(0x27d5928, 7) == t.read(0x27d5a07, 7) == bytes.fromhex('4869f010010000')):
        raise AssertionError()
    if not (t.read(0x27ca318, 4) == bytes.fromhex('48c1e105')):
        raise AssertionError()
    if not (t.read(0x27ca533, 4) == t.read(0x27ca64c, 4) == bytes.fromhex('48c1e605')):
        raise AssertionError()
    for site, addr, text in [
        (0x1f4a843, 0x5d35f5, b'round_to_val'), (0x1f4a902, 0x5d35e8, b'initial_round'),
        (0x1f4916e, 0x6422998, b'struct RawSignatureTracker with 3 elements'),
        (0x1f7b826, 0x6422148, b'struct TwapTracker with 3 elements'),
        (0x1f7bf56, 0x5d3f2d, b'user_to_id_to_waiting'),
        (0x1f1e567, 0x6422168, b'struct WaitingTwap with 4 elements'),
    ]:
        if not (t.read(site+1, 1) == b'\x8d' and site+7+v.i32(t.read(site, 7), 3) == addr):
            raise AssertionError()
        if not (t.read(t.rel.get(addr, addr), len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(addr), text.decode())
    if not (t.read(0x27cdd65, 4) == bytes.fromhex('486bcb38')):
        raise AssertionError()
    if not (t.read(0x27cdf51, 4) == t.read(0x27ce028, 4) == bytes.fromhex('486bf038')):
        raise AssertionError()


def inspect(t, frames, objs, a, market):
    outer = a in (START, ROUND, VOTE)
    arm = 'visit_seq' if a in (VOTE, 0x27e3ec0) else 'visit_map'
    tags = {ROUND: ('5Round', 'BTreeSet', '4User'), VOTE: ('UniqueKeyState', 'VoteGlobalAction', 'CValidator')}
    required = tags.get(a, ('WaitingTwap', market))
    (obj, fn), = [(obj, f) for obj in objs for f in obj.funcs
                  if all(s in f[0] for s in ('4Rows', 'StrRead', arm, *required))
                  and (a in tags or ('4User' in f[0]) == outer)]
    b = fn[1]
    code = t.read(a, t.fde[a]-a)
    if not (len(b) == len(code) == frames[a]['end']-a):
        raise AssertionError()
    rel = census.rows_for(fn)
    result = census.byte_progress.compare(b, code, rel)
    if not (result['relocation_qualified']):
        raise AssertionError()
    if not (not census.operand_check(t, obj, fn, a)[1]):
        raise AssertionError()
    name, = census.demangle([fn[0]])
    print(hex(a), name, len(code), result['raw_equal_bytes'], result['equal_non_relocation_bytes'])
    refs = []
    for (off, kind, sym, add), d, r in zip(fn[2], EDGES[a], rel, strict=True):
        if not (add == -4 and kind in (2, 4, 9) and a+off+4+v.i32(code, off) == d):
            raise AssertionError()
        label = sym.name or obj.sections[sym['st_shndx']].name
        dst = d
        if d == 0x64df508:
            if not (kind == 9 and label == 'memcpy'):
                raise AssertionError()
        elif kind == 9:
            dst = t.rel[d]
            if not (dst == GOT[d] and dst in t.fde):
                raise AssertionError()
        elif kind == 2:
            m.data(t, obj, sym, d, objs[0])
        elif d == 0x63f0a50:
            if not (label == '_Unwind_Resume'):
                raise AssertionError()
        else:
            if not (d in t.fde):
                raise AssertionError()
        helpers = m.child(t, objs, label, dst) if dst in t.fde and outer else []
        refs.append(dict(slot=hex(d), resolved=hex(dst), symbol=label, helpers=helpers))
        r.pop('symbol', None)
        print(hex(off), kind, hex(d), hex(dst), helpers)
    if not outer:
        return b
    cfi, table = v.unwind(obj, fn, t, frames[a])

    def accept(data):
        return (len(data) == len(b) and census.byte_progress.compare(b, data, rel)['relocation_qualified']
                and all(a+r['offset']+4+v.i32(data, r['offset']) == d
                        for r, d in zip(rel, EDGES[a], strict=True)))

    if not (accept(code) and not accept(code[:-1]) and not accept(code+b'\0')):
        raise AssertionError()
    for shift in (-1, 1):
        if not (not accept(t.read(a+shift, len(b)))):
            raise AssertionError()
    for i in range(len(b)):
        if not (not accept(code[:i] + bytes([code[i]^1]) + code[i+1:])):
            raise AssertionError()
    print('rejected low bit at every byte, shifts and length changes', hex(a))
    if a in tags:
        ix, other = (2, 0x1dbe580) if a == ROUND else (1, 0x1dbd1f0)
        pos = rel[ix]['offset']
        changed = bytearray(code)
        struct.pack_into('<i', changed, pos, other-a-pos-4)
        if not (other in t.fde and census.byte_progress.compare(b, changed, rel)['relocation_qualified']):
            raise AssertionError()
        if not (not accept(changed)):
            raise AssertionError()
        print('rejected redirected reader', hex(other))
    for other in ([0x278fb60, 0x27a4270, 0x27a9270, 0x27aa8a0] if a == START else []):
        alt = t.read(other, t.fde[other]-other)
        if not (census.byte_progress.compare(b, alt, rel)['relocation_qualified']):
            raise AssertionError()
        pos = rel[2]['offset']
        reader = other+pos+4+v.i32(alt, pos)
        if not (reader in t.fde and reader != 0x2d93eb0):
            raise AssertionError()
        changed = bytearray(code)
        struct.pack_into('<i', changed, pos, reader-a-pos-4)
        if not (not accept(changed) and not accept(alt)):
            raise AssertionError()
        print('rejected same layout and redirected reader', hex(other), hex(reader))
    return b, dict(start=a, end=a+len(b), offset=0, component='foundation', dependency=None,
                   symbol=name, body_sha256=v.sha(b), target_body_sha256=v.sha(code),
                   bindings=refs, relocations=rel, cfi=cfi, exception_table=table, **result)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('root', type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (__debug__):
        raise AssertionError()
    t = census.Target()
    if not (v.sha(t.raw) == census.SHA):
        raise AssertionError()
    print('node115', census.SHA)
    xrefs(t)
    frames = {f['start']: f for f in v.eh_frame_records(t.raw)[1]}
    objects = m.load(args.root / '1', args.root / '2')
    for a in (0x279a000, 0x27e3ec0):
        if not (inspect(t, frames, objects, a, 'PerpMarket') == inspect(t, frames, objects, a, 'SpotMarket')):
            raise AssertionError()
    b, rows = b'', []
    for a in (ROUND, START, VOTE):
        code, row = inspect(t, frames, objects, a, 'PerpMarket')
        row['offset'] = len(b)
        b += code
        rows.append(row)
    doc = dict(target_sha256=census.SHA, windows_total=len(rows), bytes_total=len(b),
               raw_equal_bytes=sum(row['raw_equal_bytes'] for row in rows), windows=rows)
    for name, data in [('bodies.bin', b), ('census.json', json.dumps(doc, indent=2).encode()+b'\n')]:
        if args.write:
            (HERE / name).write_bytes(data)
        if not ((HERE / name).read_bytes() == data):
            raise AssertionError()
        print(name, v.sha(data))
    census.HERE = HERE
    census.verify()


if __name__ == '__main__':
    main()
