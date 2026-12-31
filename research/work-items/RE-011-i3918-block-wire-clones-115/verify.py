"""RE-011 #3918. Static full-function check. No node execution. MIT."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import struct

import capstone
import prior

if not __debug__:
    raise RuntimeError('assertions required')

HERE = Path(__file__).resolve().parent
ITEMS = Path('research/work-items')
SHARED = runpy.run_path(str(ITEMS / 'RE-011-evm-pretty-4212780/census.py'))
ELF, REL = SHARED['elf'], SHARED['rel']
GOT = {
    0x64df480: (0x6355830, '_rjem_malloc'),
    0x64df498: (0x141e264, 'handle_error'),
    0x64df4a0: (0x635de30, '_rjem_sdallocx'),
    0x64df4c0: (0x1680cab, 'panic_in_cleanup'),
}
CALLS = {
    0x2384b20: [
        (0x232a940, 'copy_header'), (0x2322710, '5clone'), (0x2322f80, '5clone'),
        (0x64df480, '_rjem_malloc'), (0x64df508, 'memcpy'), (0x64df508, 'memcpy'),
        (0x64df498, 'handle_error'), (0x2311f50, 'Header'), (0x2303080, 'TransactionSigned'),
        (0x64df4c0, 'panic_in_cleanup'), (0x63f0a50, '_Unwind_Resume'), (0x64df4c0, 'panic_in_cleanup'),
    ],
    0x232a940: [(0x64df508, 'memcpy'), (0x64df508, 'memcpy')],
    0x3d42f10: [
        (0x432c4f0, '5human'), (0x41d2a20, '4wide'), (0x41d2a20, '4wide'),
        (0x41cee40, '6narrow'), (0x41d3f60, '6finish'), (0x64df4a0, '_rjem_sdallocx'),
        (0x43bd550, '4grow'), (0x43bd910, '7reserve'), (0x64df4a0, '_rjem_sdallocx'),
        (0x63f0a50, '_Unwind_Resume'),
    ],
}
ROWS = [
    (0x2384b20, 0x2384cfa, 'standard', 'copy_block', [(0x22eb000, 0x22eb01d), (0x22eb100, 0x22eb122)]),
    (0x232a940, 0x232ae65, 'standard', 'copy_header', [(0x2384b20, 0x2384b87)]),
    (0x3d42f10, 0x3d4318f, 'signature', 'signature', [(0x44f18f0, 0x44f1999)]),
]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def get_objects(path):
    return [ELF.Obj(p) for p in sorted(path.glob('*.o'))]


def select(objects, token):
    row, = [(o, f) for o in objects for f in o.funcs if token in f[0]]
    return row


def frame(t, a, obj, sec):
    """Read signed pcrel FDE and LSDA references independently in the image and object."""
    base = t.sec['.eh_frame_hdr'][0]
    start, off = struct.unpack('<ii', t.read(base+12+8*t.starts.index(a), 8))
    fde = base + off
    assert base+start == a and REL(t, fde+8)-4 == a
    target = t.read(fde, 4+int.from_bytes(t.read(fde, 4), 'little'))
    assert int.from_bytes(target[12:16], 'little') == t.fde[a]-a
    index, = [i for i, s in enumerate(obj.sections) if s.name == '.eh_frame']
    rels = obj.relocs[index]
    x, = [x for x, (kind, s, addend) in rels.items()
          if kind == 2 and s['st_shndx'] == sec and s['st_value']+addend == 0]
    data = obj.bytes(index)
    src = data[x-8:x-4+int.from_bytes(data[x-8:x-4], 'little')]
    assert target[16] in (0,4) and target[12:17] == src[12:17]
    begin = 17+target[16]
    assert target[begin:].rstrip(b'\0') == src[begin:].rstrip(b'\0')
    assert abs(len(target)-len(src)) in (0,4)
    table = b''
    lsda = None
    if target[16]:
        lsda = REL(t, fde+17)-4
        kind, symbol, addend = rels[x+9]
        i = symbol['st_shndx']
        assert kind == 2 and symbol['st_value']+addend == 0 and not obj.relocs[i]
        table = obj.bytes(i)
        assert table and table == t.read(lsda, len(table))
    # A zPLR CIE has a personality pointer followed by two encodings.
    cie = fde+4-int.from_bytes(target[4:8], 'little')
    obj_cie = x-4-int.from_bytes(src[4:8], 'little')
    dst_cie = t.read(cie, 4+int.from_bytes(t.read(cie, 4), 'little'))
    src_cie = data[obj_cie:obj_cie+4+int.from_bytes(data[obj_cie:obj_cie+4], 'little')]
    if target[16]:
        assert dst_cie[9:14] == b'zPLR\0'
        k, s, addend = rels[obj_cie+19]
        assert k == 2 and s.name == 'DW.ref.rust_eh_personality' and addend == 0
        slot = REL(t, cie+19)-4
        assert slot == 0x64efa28 and t.rel[slot] == 0x5cad7b0
        assert src_cie == dst_cie[:19]+bytes(4)+dst_cie[23:]
    else:
        assert src_cie == dst_cie
    return dict(fde=fde, target=target.hex(), source=src.hex(), lsda=lsda, table=table.hex(),
                cie=cie, target_cie=dst_cie.hex(), source_cie=src_cie.hex())


def caller(t, a, site, dest):
    end = t.fde[a]
    ops = list(capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64).disasm(t.read(a, end-a), a))
    assert ops[-1].address + ops[-1].size == end
    op, = [ins for ins in ops if ins.address == site]
    assert op.bytes[0] == 0xe8 and op.size == 5 and REL(t, site+1) == dest
    return dict(owner=a, end=end, site=site, raw=op.bytes.hex(), target=dest)


def helper(t, objects, obj, sym, dest):
    ref, f = SHARED['old']['fn_at'](objects, obj, sym)
    name, code, fields, _, _ = f
    n = t.fde[dest]-dest
    target = t.read(dest, n)
    row = dict(start=dest, target_size=n, source_size=len(code), symbol=name, source_sha=sha(code),
               target_sha=sha(target), match='unequal length')
    if n == len(code):
        try:
            diff, mask = SHARED['compare'](code, target, fields)
        except ValueError:
            row['match'] = 'unequal code'
        else:
            row.update(match='equal outside own fields', unequal=diff, field_bytes=len(mask))
    return row


def check(t, objects, args, offset):
    a, end, directory, token, sites = args
    obj, (name, code, fields, sec, pos) = select(objects, token)
    assert t.fde[a] == end and pos == 0 and code == obj.bytes(sec)
    target = t.read(a, end-a)
    diff, mask = SHARED['compare'](code, target, fields)
    assert len(fields) == len(CALLS[a])
    rels = []
    helpers = {}
    binding = {}
    for (x, kind, s, add), (dest, token) in zip(fields, CALLS[a]):
        assert REL(t, a+x) == dest
        key = SHARED['old']['symbol_key'](obj, s)
        assert token in key and binding.setdefault(dest, key) == key
        assert kind == (9 if dest in GOT or dest == 0x64df508 else 4)
        if dest in GOT:
            addr, suffix = GOT[dest]
            assert key.endswith(suffix) and t.rel[dest] == addr and addr in t.fde
        elif dest == 0x64df508:
            assert key == 'memcpy' and SHARED['imported']('.rela.dyn', 6, dest, key)
        elif dest == 0x63f0a50:
            assert key == '_Unwind_Resume' and t.read(dest, 2) == bytes.fromhex('ff25')
            assert REL(t, dest+2) == 0x64ee178 and SHARED['imported']('.rela.plt', 7, 0x64ee178, key)
        elif dest not in helpers:
            helpers[dest] = helper(t, objects, obj, s, dest)
        rels.append(dict(offset=x, width=4, kind=kind, addend=add, target=dest, object_symbol=key))
    assert len(set(binding.values())) == len(binding)
    checked, unequal = prior.check_body(target, code, a, rels)
    assert [checked[r['offset']][1] for r in rels] == [d for d, _ in CALLS[a]] and unequal == diff
    frame_data = frame(t, a, obj, sec)
    xrefs = [caller(t, i, site, a) for i, site in sites]
    return dict(start=a, end=end, symbol=name, source_offset=offset, source_sha=sha(code),
                target_sha=sha(target), target_hex=target.hex(), raw_unequal=diff,
                raw_equal=len(code)-len(diff), outside_fields=len(code)-len(mask),
                relocations=rels, unwind=frame_data, helpers=list(helpers.values()), xrefs=xrefs), code


def expect_reject(fn, *args):
    try:
        fn(*args)
    except (ValueError, AssertionError, KeyError):
        return
    raise ValueError('mutation survived')


def collect(t, build):
    rows, binary = [], b''
    for info in ROWS:
        a, end, directory, _, sites = info
        objs = get_objects(build / directory)
        row, body = check(t, objs, info, len(binary))
        rels = row['relocations']
        target = bytes.fromhex(row['target_hex'])
        for wrong in [body[:-1], body+b'\0', t.read(a+1, len(body)), bytes([body[0]^1])+body[1:]]:
            expect_reject(prior.check_body, target, wrong, a, rels)
        for i in range(len(rels)):
            expect_reject(prior.check_body, target, body, a, rels[:i]+rels[i+1:])
        expect_reject(prior.check_body, target, body, a, rels+rels[:1])
        addresses = [site+1 for _, site in sites]+[a+x['offset'] for x in rels]
        addresses += [a, end-1, row['unwind']['fde']+12, row['unwind']['cie']+9]
        if row['unwind']['lsda']:
            addresses.append(row['unwind']['lsda'])
        read = t.read
        for address in addresses:
            def flip(start, n):
                result = bytearray(read(start, n))
                if start <= address < start+len(result):
                    result[address-start] ^= 1
                return bytes(result)
            try:
                t.read = flip
                expect_reject(check, t, objs, info, len(binary))
            finally:
                t.read = read
        print(f'{a:#x}..{end:#x} raw {row["raw_equal"]}/{len(body)}, equal outside fields '
              f'{row["outside_fields"]}, fields {len(rels)}, rejected {len(addresses)} target mutations '
              f'and {len(rels)+5} body/field controls')
        for h in row['helpers']:
            print(f'  {h["start"]:#x} {h["source_size"]}/{h["target_size"]} {h["match"]}')
        rows.append(row)
        binary += body
    assert rows[0]['helpers'][0]['source_sha'] == rows[1]['source_sha']
    assert rows[0]['helpers'][0]['symbol'] == rows[1]['symbol']
    return rows, binary


def vector_baseline(t, output):
    """Separate ordinary Vec build. Record the three unmasked bytes and its allocator helpers."""
    units = get_objects(output/'standard_vec')
    obj, (symbol, code, fields, _, _) = select(units, 'signature')
    row = dict(symbol=symbol, source_hex=code.hex(), source_sha=sha(code), helpers=[], fields=[])
    a = 0x3d42f10
    n = t.fde[a] - a
    assert len(code) == n and len(fields) == 10
    target = t.read(a, n)
    masked = set()
    for (x, kind, sym, add), (dest, token) in zip(fields, CALLS[a]):
        assert kind == (9 if dest in GOT else 4) and add == -4 and REL(t, a+x) == dest
        name = SHARED['old']['symbol_key'](obj, sym)
        assert code[x:x+4] == bytes(4)
        masked.update(range(x,x+4))
        row['fields'].append([x, kind, add, name, dest])
        if dest in (0x43bd550, 0x43bd910):
            assert ('finish_grow' if dest == 0x43bd550 else 'do_reserve_and_handle') in name
            h = helper(t, units, obj, sym, dest)
            assert h['match'] == 'equal outside own fields'
            h.pop('symbol')  # ThinLTO's promotion suffix depends on checkout path.
            row['helpers'].append(h)
            row['fields'][-1][3] = name.split('.llvm.')[0]
    row['differences'] = [i for i in range(n) if i not in masked and target[i] != code[i]]
    assert row['differences'] == [502,505,506] and len(row['helpers']) == 2
    print('negative Vec::try_reserve', n, row['differences'], 'finish_grow and reserve match outside fields')
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('build', type=Path)
    ap.add_argument('--write', action='store_true')
    args = ap.parse_args()
    t = ELF.Target()
    assert ELF.SHA == prior.SHA
    print('RE-011 #3918 #115', ELF.SHA)
    checks = prior.prior()
    for row in checks:
        assert row['end'] == t.fde[row['start']]
        print(f'prior {row["start"]:#x} raw {row["raw_equal"]}, outside fields {row["unmasked"]}, fields {row["nrel"]}')
    rows, bodies = collect(t, args.build)
    _, (_, alternate, _, _, _) = select(get_objects(args.build/'recheck_length'), 'copy_block')
    assert len(alternate) == 513
    print('negative redundant length check', len(alternate), sha(alternate))
    result = dict(target_sha256=ELF.SHA, records=rows, prior=checks, got=GOT,
                  signature_vec=vector_baseline(t,args.build),
                  wrong_length=dict(sha=sha(alternate), length=len(alternate), source_hex=alternate.hex()))
    for name, data in [('census.json', (json.dumps(result, indent=2, sort_keys=True)+'\n').encode()), ('bodies.bin', bodies)]:
        if args.write:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data
        print(name, sha(data))


if __name__ == '__main__':
    main()
