"""RE-010 #3925. Compare the owned Vec writers of Vault user-state records."""
import argparse
import json
import struct
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / 'RE-010-i3925-vaults-vec-time'))
from compare import reg, v

PACKET = str(HERE.relative_to(v.ROOT))
# State, parent Vault, borrowed record, pair writer, independent tuple element.
PATHS = [
    (0x28baab0, 0x28b9990, 0x28baef0, 0x2287b80, 0x2295300),
    (0x44a7740, 0x44a6a20, 0x44a7470, 0x41bd090, 0x41d3bc0),
    (0x4d7f960, 0x4d7e5d0, 0x4d7f3b0, 0x5316e80, 0x5323f90),
]


def extents(data):
    return {r['start']: r for r in v.fde_extents(data)[1] if r['section'] == '.text'}


def frame(data, row, key):
    p = row[key]
    length, = struct.unpack('<I', v.va_bytes(data, p, 4))
    return v.va_bytes(data, p, 4 + length)


def rebuild(out, size):
    root = out/'x86_64-unknown-linux-gnu/release'
    funcs, literals = {}, {}
    for path in sorted((root/'deps').glob(v.BIN_NAME + '-*.rcgu.o')):
        obj = path.read_bytes()
        if path.name.endswith('.rcgu.o.rcgu.o') or not obj.startswith(b'\x7fELF'):
            continue
        for name, code, slots in v.object_relocated_functions(obj):
            funcs[name] = code, slots
        with path.open('rb') as stream:
            elf = ELFFile(stream)
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] == 4 and isinstance(sym['st_shndx'], int):
                    sec = elf.get_section(sym['st_shndx'])
                    if sec.name.startswith('.rodata'):
                        pos = sym['st_value']
                        literals[sym.name] = sec.data()[pos:pos+4]
    name, = [s for s, (b, _) in funcs.items() if 'UserState$GT$9serialize' in s and len(b) == size]
    body, slots = funcs[name]
    helpers = {}
    for r in slots:
        if r['kind'] == 2 and not r['rodata_bytes']:
            r['rodata_bytes'] = literals[r['symbol']].hex()
        if r['kind'] == 4:
            helpers[r['symbol']] = funcs[r['symbol'].removeprefix('.text.')]
    exe = root/v.BIN_NAME
    with exe.open('rb') as stream:
        sym, = ELFFile(stream).get_section_by_name('.symtab').get_symbol_by_name(name)
        assert sym['st_size'] == size
        addr = sym['st_value']
    linked = exe.read_bytes()
    row = extents(linked)[addr]
    assert row['end'] == addr + size and row['lsda'] is None
    assert v.bp.compare(body, v.va_bytes(linked, addr, size), slots)['relocation_qualified']
    return name, body, slots, helpers, row, frame(linked, row, 'cie'), frame(linked, row, 'fde')


def predict(data, fdes, path):
    state, parent, borrowed, pair, element = path
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True

    def decode(a):
        assert a != state
        ins = list(cs.disasm(v.va_bytes(data, a, fdes[a]['end']-a), a))
        assert ins[-1].address + ins[-1].size == fdes[a]['end']
        return ins

    def call(a, sizes):
        edges = [(i.address, i.operands[0].imm) for i in decode(a)
                 if i.mnemonic == 'call' and i.operands[0].type == capstone.CS_OP_IMM]
        matches = [(site, dst) for site, dst in edges if dst in fdes and fdes[dst]['end']-dst in sizes]
        dst, = {dst for _, dst in matches}
        return dict(from_va=hex(a), sites=[hex(s) for s, _ in matches], dest=dst)

    caller = call(pair, (1087, 1095))
    assert caller['dest'] == state and len(caller['sites']) == 1
    places = dict(write_uint=call(pair, (901,)), write_sint=call(element, (1127, 1115)),
                  write_str=call(parent, (532, 650)), do_reserve_and_handle=call(parent, (142,)))
    assert call(element, (901,))['dest'] == places['write_uint']['dest']
    assert call(pair, (142,))['dest'] == places['do_reserve_and_handle']['dest']
    key = 'write_time' if state == PATHS[0][0] else 'collect_str'
    places[key] = call(parent, (172, 337))
    refs = [(i.address, i.address+i.size+i.disp) for i in decode(borrowed)
            if i.mnemonic == 'lea' and 'rip' in i.op_str]
    for literal in (['n', 'v', 'l', 'Time'] if key == 'write_time' else ['n', 'v', 'l']):
        hits = [(s, dst) for s, dst in refs if v.va_bytes(data, dst, len(literal)) == literal.encode()]
        dst, = {dst for _, dst in hits}
        places[literal] = dict(from_va=hex(borrowed), sites=[hex(s) for s, _ in hits], dest=dst)
    return caller, places


def place(body, slots, start, places):
    linked = bytearray(body)
    used = set()
    for r in slots:
        off = r['offset']
        assert r['width'] == 4 and r['addend'] == -4 and body[off:off+4] == bytes(4)
        if r['kind'] == 2:
            key = bytes.fromhex(r['rodata_bytes']).decode()
        else:
            assert r['kind'] == 4 and body[off-1] == 0xe8
            key, = [k for k in places if '_' in k and k in r['symbol']]
        used.add(key)
        struct.pack_into('<i', linked, off, places[key]['dest'] + r['addend'] - start - off)
    assert used == places.keys()
    return bytes(linked)


def measure(data, fdes, path, build, offset):
    name, body, slots, helpers, row, cie, fde = build
    a = path[0]
    caller, places = predict(data, fdes, path)
    code = place(body, slots, a, places)
    target = v.va_bytes(data, a, len(body))
    assert code == target and v.masked_hits(data, code, []) == [a]
    before, dests, strings, neg = v.check(data, a, body, slots)
    count = len(body)-4*len(slots)
    assert strings == len(slots)-18
    assert neg == dict(bit_flips_rejected=count, bit_flip_sites=count,
                       reloc_shifts_rejected=len(slots), truncation_rejected=1)
    for key, witness in places.items():
        wrong = {**places, key: dict(dest=witness['dest']+1)}
        assert place(body, slots, a, wrong) != target
    neg['wrong_destinations_rejected'] = len(places)
    native = fdes[a]
    assert native['lsda'] is None and cie == frame(data, native, 'cie')
    moved = bytearray(fde)
    struct.pack_into('<Ii', moved, 4, native['fde']+4-native['cie'], a-native['fde']-8)
    assert bytes(moved) == frame(data, native, 'fde')
    unwind = dict(source=row, target=native, cie=cie.hex(), original=fde.hex(), placed=moved.hex())
    calls = {}
    for r, dst in zip(slots, dests):
        if r['kind'] != 4 or hex(dst) in calls:
            continue
        b, rs = helpers[r['symbol']]
        t = v.va_bytes(data, dst, fdes[dst]['end']-dst)
        mask = v.mask_of(rs)
        diffs = [i for i,(x,y) in enumerate(zip(b,t)) if x != y and i not in mask]
        calls[hex(dst)] = dict(size=len(b), target_size=len(t), object_sha256=v.sha(b),
                               target_sha256=v.sha(t), mask_offsets=[s['offset'] for s in rs],
                               unmasked_diffs=diffs if len(b) == len(t) else None)
    assert len(calls) == 5
    print(hex(a), caller['sites'], len(body), 'raw before', before['raw_equal_bytes'],
          'unmasked', count, 'slots', len(slots), 'after', len(code), v.sha(code))
    print('CIE/FDE bytes', len(cie), len(fde), 'controls', neg)
    for dst, c in calls.items():
        print(dst, c['size'], c['target_size'], c['unmasked_diffs'])
    return code, dict(id=f'node115-i3925-vaults-record-{a:x}', start=a, end=a+len(body),
                      start_va=hex(a), size=len(body), body_offset=offset, source_offset=offset,
                      symbol=name, object_sha256=v.sha(body), body_sha256=v.sha(code),
                      source_body_sha256=v.sha(code), target_body_sha256=v.sha(target),
                      relocations=[], object_relocations=slots, before=before,
                      after=v.bp.compare(code, target, []), destinations=dests, caller=caller,
                      witnesses=places, negative_controls=neg, unwind=unwind, callees=calls)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('dirs', nargs=4, type=Path, help='two out-of-line and two inline Cargo output roots')
    ap.add_argument('--write', action='store_true')
    ap.add_argument('--register', action='store_true')
    args = ap.parse_args()
    data = v.load_target()
    fdes = extents(data)
    print(v.TARGET_SHA256)
    records, bodies, files = [], b'', {}
    for size, dirs, paths in [(1087, args.dirs[:2], PATHS[:1]), (1095, args.dirs[2:], PATHS[1:])]:
        build = rebuild(dirs[0], size)
        assert dirs[0].resolve() != dirs[1].resolve() and build == rebuild(dirs[1], size)
        _, body, slots = build[:3]
        assert v.masked_hits(data, body, slots) == [p[0] for p in paths]
        files[f'object-{size}.bin'] = body
        print('two builds', size, v.sha(body))
        for path in paths:
            code, record = measure(data, fdes, path, build, len(bodies))
            records.append(record)
            bodies += code
    doc = dict(packet=PACKET, target_sha256=v.TARGET_SHA256, records=records)
    files.update({'bodies.bin': bodies, 'records.json': (json.dumps(doc, indent=1, sort_keys=True)+'\n').encode()})
    for file, content in files.items():
        if args.write:
            (HERE/file).write_bytes(content)
        assert (HERE/file).read_bytes() == content
    if args.register:
        reg.PACKET = PACKET
        wins = [reg.window(r,i) for i,r in enumerate(records)]
        for w in wins:
            w['label'] = 'Vault user-state record o/n/v/l, owned Vec writer ' + hex(w['start'])
            w['boundary_basis'] = 'Complete node #115 .text FDE, rustc 1.95.0 ThinLTO, disjoint call and literal placements, unique raw hit'
            del w['relocations']
        for old in reg.vreg.load()['windows']:
            for w in wins:
                if old['target'] == 'node115' and old['id'] != w['id']:
                    assert old['end'] <= w['start'] or w['end'] <= old['start'], old['id']
        pins = {PACKET+'/'+f: v.sha(files[f]) for f in ('records.json','bodies.bin')}
        print('replaced, added', reg.vreg.upsert_windows(wins, evidence=pins))


if __name__ == '__main__':
    main()
