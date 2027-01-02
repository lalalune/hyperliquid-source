"""RE-001. MultiSigTracker JSON sequence arm."""
import argparse
import json
from pathlib import Path
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, 'research/work-items/RE-001-node115-foundation-json-time')
from replay import census as c, digest, eh_frame_records, rebuild

MEMBERS = 0x281a470
CASES = {MEMBERS: ('Key', 'Members')}
FIELDS = {MEMBERS: [
    0x64e6708, 0x1dca800, 0x2447f90, 0x64df4a0,
    0x2da74d0, 0x5f7454, 0x2e322d0, 0x246e3a0,
    0x64df4c0, 0x2775a10, 0x64df4c0, 0x246e3a0,
    0x63f0a50, 0x64df4a0, 0x63f0a50, 0x64df4c0,
]}
GOT = {0x64e6708: 0x43bbe90, 0x64df4a0: 0x635de30, 0x64df4c0: 0x1680cab}


def check_data(t, obj, sym, dest):
    i, off, size = obj.referent(sym, 0)
    if not (dest == 0x5f7454):
        raise AssertionError()
    if not (obj.bytes(i)[off:off+13] == t.read(dest, 13) == b'duplicate key'):
        raise AssertionError()
    return 'duplicate key'


def unwind(t, f, obj, fn):
    # The FDE's initial location and LSDA are PC32 relocations.
    i, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rel = obj.relocs[i]
    loc, = [x for x, (k, s, add) in rel.items() if k == 2 and not add and s['st_shndx'] == fn[3]]
    raw = obj.bytes(i)
    start = loc - 8
    cie = start + 4 - struct.unpack_from('<I', raw, start + 4)[0]
    if not (rel[cie + 19][1].name == 'DW.ref.rust_eh_personality'):
        raise AssertionError()
    if not (rel[loc + 9][0] == 2 and rel[loc + 9][2] == 0):
        raise AssertionError()
    j = rel[loc + 9][1]['st_shndx']
    if not (obj.sections[j].name == '.gcc_except_table.' + fn[0]):
        raise AssertionError()
    table = obj.bytes(j)
    if not (table and t.read(f['lsda'], len(table)) == table):
        raise AssertionError()
    cfi = {}
    for offset, va, fields in [(cie, f['cie'], range(19, 23)),
                               (start, f['fde'], [*range(4, 12), *range(17, 21)])]:
        size = 4 + struct.unpack_from('<I', raw, offset)[0]
        target_size = 4 + struct.unpack('<I', t.read(va, 4))[0]
        source = raw[offset:offset+size]
        capture = t.read(va, target_size)
        if offset == start:
            # The object FDE ends in four more DW_CFA_nop bytes.
            if not ((size, target_size) == (88, 84)):
                raise AssertionError()
            if not (source[target_size:] == bytes(4)):
                raise AssertionError()
            if not (struct.unpack_from('<I', source, 12)[0] == len(fn[1])):
                raise AssertionError()
            if not (source[21:target_size] == capture[21:]):
                raise AssertionError()
            cfi = dict(object_fde=source.hex(), linked_fde=capture.hex())
            print('FDE', hex(va), source.hex(), capture.hex())
            fields = [*range(4), *fields]
        else:
            if not (size == target_size == 32):
                raise AssertionError()
        if not (all(x == y or n in fields for n, (x, y) in enumerate(
            zip(capture, source[:target_size], strict=True)))):
            raise AssertionError()
    if not (t.rel[0x64efa28] == 0x5cad7b0):
        raise AssertionError()
    return table.hex(), cfi


def controls(t, target, base):
    results = []
    for width in (19, 21, 25):
        funcs = [f for path in sorted((base/f'control{width}').glob('dmaps.dmaps.*.rcgu.o'))
                 for f in c.Obj(path).funcs]
        visitor, = [f for f in funcs if all(x in f[0] for x in
                    ('4Rows', 'visit_seq', 'serde_json', 'Members'))]
        helper, = [f for f in funcs if all(x in f[0] for x in ('3Key', 'SetValZST', 'dying_next'))]
        if not (len(visitor[1]) == (870 if width == 25 else 838)):
            raise AssertionError()
        if width != 25:
            if not (c.byte_progress.compare(visitor[1], target.body(MEMBERS),
                                           c.rows_for(visitor))['relocation_qualified']):
                raise AssertionError()
        if not (len(helper[1]) == 938):
            raise AssertionError()
        stats = c.byte_progress.compare(helper[1], target.body(0x2447f90), c.rows_for(helper))
        if not (not stats['relocation_qualified']):
            raise AssertionError()
        print('width', width, 'visitor', len(visitor[1]), 'dying_next',
              stats['equal_non_relocation_bytes'], stats['non_relocation_bytes'])
        results.append(dict(width=width, visitor_bytes=len(visitor[1]),
                            visitor_sha256=digest(visitor[1]), helper_sha256=digest(helper[1]),
                            helper_equal=stats['equal_non_relocation_bytes']))
    return results


def compare(t, target, frames, base):
    visitors, functions = {}, {}
    for path in sorted((base/'mfinal').glob('dmaps.dmaps.*.rcgu.o')):
        obj = c.Obj(path)
        for fn in obj.funcs:
            functions.setdefault(fn[0], []).append(fn)
            if all(x in fn[0] for x in ('4Rows', 'visit_seq', 'serde_json')):
                for a, (key, value, *_) in CASES.items():
                    if key in fn[0] and value in fn[0]:
                        if not (a not in visitors):
                            raise AssertionError()
                        visitors[a] = obj, fn, digest(path.read_bytes())
    pool, rows = bytearray(), []
    for a, (key, value, *_) in CASES.items():
        obj, fn, obj_hash = visitors[a]
        symbol, = c.demangle([fn[0]])
        if not ('StrRead' in symbol):
            raise AssertionError()
        body, code, rel = fn[1], target.body(a), c.rows_for(fn)
        if not (len(body) == len(code) == frames[a]['end']-a):
            raise AssertionError()
        metrics = c.byte_progress.compare(body, code, rel)
        if not (metrics['relocation_qualified'] and not c.operand_check(t, obj, fn, a)[1]):
            raise AssertionError()
        constants, names, helpers = {}, [], {}
        for r, (_, k, sym, add), dest in zip(rel, fn[2], FIELDS[a], strict=True):
            if not (k in (2, 4, 9) and add == -4):
                raise AssertionError()
            r.pop('symbol')
            if k == 2:
                names.append('data')
                constants[hex(dest)] = check_data(t, obj, sym, dest)
                continue
            name = sym.name or obj.sections[sym['st_shndx']].name.removeprefix('.text.')
            names.append(name)
            va = dest
            if k == 9:
                va = GOT[dest]
                if not (t.rel[dest] == va):
                    raise AssertionError()
            if va == 0x63f0a50:
                if not (name == target.plt_import(va) == '_Unwind_Resume'):
                    raise AssertionError()
                continue
            if not (va in t.fde):
                raise AssertionError()
            if name in functions and hex(va) not in helpers:
                if isinstance(sym['st_shndx'], int):
                    helper, = [x for x in obj.funcs if x[3] == sym['st_shndx'] and x[4] == sym['st_value']]
                else:
                    helper, = functions[name]
                src, actual = helper[1], target.body(va)
                info = dict(compiled=len(src), target=len(actual), source_sha256=digest(src),
                            target_sha256=digest(actual))
                if len(src) == len(actual):
                    result = c.byte_progress.compare(src, actual, c.rows_for(helper))
                    info.update(qualified=result['relocation_qualified'], raw=result['raw_equal_bytes'])
                helpers[hex(va)] = info
                print('helper', hex(va), len(src), len(actual), info.get('qualified'), info.get('raw'))
        for va in (0x2447f90, 0x246e3a0, 0x2775a10):
            if not (helpers[hex(va)]['qualified']):
                raise AssertionError()
        names = c.demangle(names)
        if not (all(x in names[0] for x in ('grow_one', key, value))):
            raise AssertionError()
        if not ('SeqAccess' in names[1] and 'next_element_seed' in names[1]):
            raise AssertionError()
        if not ('dying_next' in names[2] and key in names[2]):
            raise AssertionError()
        if not (names[7] == names[11] and 'Drop' in names[7]):
            raise AssertionError()
        if not ('from_unique_rows' in names[4] and value in names[4]):
            raise AssertionError()

        def valid(buf):
            if len(buf) != len(body):
                return False
            bindings = [a+r['offset']+4+struct.unpack_from('<i', buf, r['offset'])[0] for r in rel]
            return bindings == FIELDS[a] and c.byte_progress.compare(body, buf, rel)['relocation_qualified']

        if not (valid(code) and not valid(code[:-1]) and not valid(code+b'\0')):
            raise AssertionError()
        if not (not valid(t.read(a+1, len(code)))):
            raise AssertionError()
        for i in range(len(code)):
            changed = bytearray(code)
            changed[i] ^= 1
            if not (not valid(changed)):
                raise AssertionError()
        for j, wrong in ((2, 0x246e3a0), (7, 0x2447f90), (4, 0x3cb9cd0)):
            pos = rel[j]['offset']
            changed = bytearray(code)
            struct.pack_into('<i', changed, pos, wrong-a-pos-4)
            if not (c.byte_progress.compare(body, changed, rel)['relocation_qualified']):
                raise AssertionError()
            if not (not valid(changed)):
                raise AssertionError()
            print('rejected wrong destination', hex(pos), hex(wrong))
        f = frames[a]
        lsda, cfi = unwind(t, f, obj, fn)
        print(hex(a), hex(f['fde']), obj_hash, len(body), metrics['raw_equal_bytes'],
              metrics['equal_non_relocation_bytes'], len(rel), len(lsda)//2)
        rows.append(dict(start=a, end=f['end'], component='foundation', dependency=None,
                         offset=len(pool), symbol='L1Map JSON (model) ' + symbol,
                         body_sha256=digest(body), target_body_sha256=digest(code), object_sha256=obj_hash,
                         relocations=rel, names=names, destinations=list(map(hex, FIELDS[a])),
                         constants=constants, helper_checks=helpers, exception_table=lsda, cfi=cfi,
                         **{k: f[k] for k in ('cie','fde','lsda')}, **metrics))
        pool.extend(body)
    doc = dict(target_sha256=c.SHA, key_controls=controls(t, target, base), windows_total=len(rows), bytes_total=len(pool),
               raw_equal_bytes=sum(w['raw_equal_bytes'] for w in rows), windows=rows)
    return bytes(pool), json.dumps(doc, indent=2).encode() + b'\n'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs', nargs=2, type=Path)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if not (args.dirs[0].resolve() != args.dirs[1].resolve()):
        raise AssertionError()
    t, target = c.Target(), rebuild.Target()
    if not (digest(t.raw) == c.SHA):
        raise AssertionError()
    print('node115', c.SHA, 'capstone', capstone.__version__)
    cies, records = eh_frame_records(t.raw)
    frames = {f['start']: f for f in records}
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    if not (cies[frames[MEMBERS]['cie']]['personality_slot'] == 0x64efa28):
        raise AssertionError()
    for a, site, dest in [
        (0x1e58fa0, 0x1e59217, 0x2d7ac80), (0x1e58fa0, 0x1e5931b, 0x2d7ac80),
        (0x2d7ac80, 0x2d7ad71, MEMBERS), (MEMBERS, 0x281a52a, 0x1dca800),
        (0x1dca800, 0x1dcaab6, 0x1ee08e0),
    ]:
        if not ((site, 5, 'call', hex(dest)) in md.disasm_lite(target.body(a), a)):
            raise AssertionError()
        print('call', hex(a), hex(site), hex(dest))
    for a, site, dest, text in [
        (0x1e58fa0, 0x1e5942e, 0x5d3643, b'user_to_multi_sig_signers'),
        (0x1e58fa0, 0x1e59642, 0x6421e78, b'struct MultiSigTracker with 1 element'),
        (0x1ee08e0, 0x1ee0f2e, 0x5d3605, b'authorizedUsers'),
        (0x1ee08e0, 0x1ee134b, 0x5d3614, b'threshold'),
        (0x1ee08e0, 0x1ee0f89, 0x6421e68, b'struct MultiSigSigners with 2 elements'),
    ]:
        if not (any(x == site and n == 7 and m == 'lea' and 'rip' in op
                   for x, n, m, op in md.disasm_lite(target.body(a), a))):
            raise AssertionError()
        if not (site + 7 + struct.unpack('<i', t.read(site+3, 4))[0] == dest):
            raise AssertionError()
        if not (t.read(t.rel.get(dest, dest), len(text)) == text):
            raise AssertionError()
        print('descriptor', hex(site), hex(dest), text.decode())
    first, second = [compare(t, target, frames, d) for d in args.dirs]
    if not (first == second):
        raise AssertionError()
    for name, blob in zip(('bodies.bin', 'census.json'), first):
        if args.write:
            (HERE/name).write_bytes(blob)
        if not ((HERE/name).read_bytes() == blob):
            raise AssertionError()
        print(name, digest(blob))
    c.HERE = HERE
    c.verify()


if __name__ == '__main__':
    main()
