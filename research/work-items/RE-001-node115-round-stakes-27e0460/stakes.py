"""RE-001 #3906. Three #115 sequence readers of round to validator stakes."""
import argparse
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-001-node115-no-voter-2814490'))
from empty import bindings, c, edge, fde_extents, frame_check, lea, sha
from levels import ARRAY, BYTE, JSON, RESUME, SLOTS, imports, unwind

PAIR = 'alt_state_decode::Round, alt_state_decode::CValidatorStakes'
GROW, BUILD = 0x64e67a8, 0x2da65e0
SLOTS.update({GROW: 0x43bc0c0, 0x64e83f8: 0x36fdc60})
# Size, caller, call, access, tuple reader, row scaling shift.
CASES = {
    0x27d0ef0: (877, 0x1ba6650, 0x1ba6b48, BYTE, 0x264dd40, 0x27d0fac),
    0x27e0460: (891, 0x1ba6650, 0x1ba6833, ARRAY, 0x1a82bb0, 0x27e04f0),
    0x27f5150: (699, 0x2d68f00, 0x2d68ff1, JSON, 0x1dd1490, 0x27f51c0),
}


def targets(fmt, reader):
    free, panic, elem = 0x64df4a0, 0x64df4c0, 0x22fbda0
    msg, row, err = 0x5f7454, 0x2782c30, 0x64df498
    if fmt == JSON:
        head = [GROW, reader, elem, free, BUILD, msg, 0x2e322d0]
    else:
        head = [0x64df480] + ([err] if fmt == BYTE else [])
        head += [reader, GROW, BUILD, elem, free, msg, 0x18bdb30]
        head += [0x642e2b8, 0x64df520] if fmt == BYTE else [err]
    return head + [row, panic, elem, free, RESUME, panic, 0x2778350, RESUME, panic]


def run(args):
    t = c.Target()
    print('node115', c.SHA)
    imports(t)
    for site in (0x1a40228, 0x1a40bde):
        edge(t, 0x1a40020, site, 0x1ba6650)
    for site in (0x1f91174, 0x1f91383):
        edge(t, 0x1f90ec0, site, 0x2d68f00)
    edge(t, 0x1dd1490, 0x1dd1601, 0x1f97ac0)
    for site, text in [(0x1a406e3, b'initial_round'), (0x1a40766, b'round_to_val'),
                       (0x1f914a5, b'initial_round'), (0x1f9132a, b'round_to_val'),
                       (0x1f981fb, b'validator_to_stake'), (0x1f9871f, b'max_n_validators'),
                       (0x1f987ff, b'hvstruct CValidatorStakes with 3 elements')]:
        if not (t.read(lea(t, site), len(text)) == text):
            raise AssertionError()
        print(hex(site), hex(lea(t, site)), text)
    if not (t.read(0x1f9133b, 4) == struct.pack("<I", len(b"round_to_val"))):
        raise AssertionError()
    for cap in (0x27e047b, 0x27d0f13):
        if not (t.read(cap, 4) == struct.pack('<I', (1 << 20)//80)):
            raise AssertionError()
    if not (t.read(0x642e2b8 + 8, 16) == struct.pack('<QII', 64, 1096, 17)):
        raise AssertionError()
    if not (t.read(t.rel[0x642e2b8], 64).endswith(b'serde_core/src/de/value.rs')):
        raise AssertionError()
    frames = {f['start']: f for f in fde_extents.eh_frame_records(t.raw)[1]}
    objects = [c.Obj(p) for p in c.objects(args.deps, 'map_rows')]

    def compare(a, n, contains):
        if not (frames[a]['end'] == t.fde[a] == a + n):
            raise AssertionError()
        [(obj, fn)] = [(o, f) for o in objects for f in o.funcs
                       if len(f[1]) == n and contains in f[0] and 'CValidatorStakes' in f[0]]
        name = c.demangle([fn[0]])[0]
        target = t.read(a, n)
        counts, bad, literals = c.operand_check(t, obj, fn, a)
        if not (not bad):
            raise AssertionError()
        rel = c.rows_for(fn)
        result = c.byte_progress.compare(fn[1], target, rel)
        if not (result['relocation_qualified']):
            raise AssertionError()
        frame = frames[a]
        eh = unwind(t, obj, fn, frame) if frame['lsda'] else frame_check(t, frame, obj, fn)
        print(hex(a), hex(a+n), name)
        print('source', sha(fn[1]), 'target', sha(target))
        print('raw', result['raw_equal_bytes'], 'non-reloc', result['equal_non_relocation_bytes'])
        fields = []
        for r in rel:
            off = r['offset']
            delta = struct.unpack_from('<i', target, off)[0]
            fields.append(f"{off}:{r['type']}:{r['addend']}:{delta}")
        print('offset:type:addend:linked_i32', *fields)
        print('CFI', eh['cfi_hex'], 'LSDA', eh.get('lsda_hex', 'absent'))
        return obj, fn, name, target, rel, result, eh, counts, literals

    helpers = {}
    for a, n, tag in [(0x1a82bb0, 2745, 'any_inner'), (0x264dd40, 126, 'visit_u8'),
                      (0x1dd1490, 935, 'next_element_seed'), (BUILD, 511, 'build'),
                      (0x1f97ac0, 4725, 'deserialize_struct')]:
        helpers[a] = compare(a, n, tag)[2]
    rows, bodies = [], bytearray()
    for a, (size, caller, site, fmt, reader, scale) in CASES.items():
        edge(t, caller, site, a)
        if not (t.read(scale, 4) == bytes.fromhex('48c1e104')):
            raise AssertionError()
        obj, fn, name, target, rel, result, eh, counts, literals = compare(a, size, 'visit_seq')
        if not (fmt in name and PAIR in name and b'duplicate key' in literals):
            raise AssertionError()
        want = targets(fmt, reader)
        bound = bindings(t, obj, fn, a, target, want)
        for addr in (reader, BUILD):
            if not (bound[want.index(addr)]['symbol'] == helpers[addr]):
                raise AssertionError()
        if not (PAIR in bound[want.index(GROW)]['symbol']):
            raise AssertionError()
        if not (PAIR in bound[want.index(0x22fbda0)]['symbol']):
            raise AssertionError()
        if not (bound[want.index(0x2782c30)]['symbol'].endswith('::<alt_state_decode::CValidatorStakes>')):
            raise AssertionError()
        for off in (0, scale+3-a, len(target)-5):
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            if not (not c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
        for r in rel:
            corrupt = bytearray(target)
            corrupt[r['offset']] ^= 1
            if not (c.byte_progress.compare(fn[1], corrupt, rel)['relocation_qualified']):
                raise AssertionError()
            try:
                bindings(t, obj, fn, a, corrupt, want)
            except AssertionError:
                continue
            raise AssertionError('redirected field accepted')
        print('rejected 3 byte changes and', len(rel), 'redirections')
        rows.append(dict(start=a, end=t.fde[a], caller=hex(caller), call_site=hex(site),
                         component='foundation', dependency=None, rust_symbol=name,
                         symbol='SmallMap<Round, CValidatorStakes>::visit_seq ' + fmt,
                         body_sha256=sha(fn[1]), target_body_sha256=sha(target), offset=len(bodies),
                         raw_equal_bytes=result['raw_equal_bytes'], comparison=result,
                         operands=dict(counts), relocations=bound, unwind=eh))
        bodies.extend(fn[1])
    doc = dict(target_sha256=c.SHA, crate='map_rows', windows_total=3, bytes_total=len(bodies),
               raw_equal_bytes=sum(r['raw_equal_bytes'] for r in rows), unique_bodies=3, windows=rows)
    for file, data in [('bodies.bin', bodies), ('census.json', (json.dumps(doc, indent=2)+'\n').encode())]:
        if args.write:
            (HERE / file).write_bytes(data)
        else:
            if not ((HERE / file).read_bytes() == data):
                raise AssertionError()
if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('deps', type=Path)
    parser.add_argument('--write', action='store_true')
    run(parser.parse_args())
