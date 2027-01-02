#!/usr/bin/env python3
"""Independently relocate std::io::ErrorKind::fmt in the #115 formatter group."""
import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TRIPLE = 'x86_64-unknown-linux-gnu'
START = 0x17A08D0
PEERS = (0x16A12B0, 0x5C383F0)
NEXT = 0x17A21E0
WITNESSES = {START: 44, PEERS[0]: 47, PEERS[1]: 47, NEXT: 47,
             0x17A0730: 25, 0x17A0A10: 445}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def rebuild():
    cmd = ['rustc', '+1.95.0']
    out = subprocess.check_output(cmd + ['--print', 'target-libdir', '--target', TRIPLE])
    std, = Path(out.decode().strip()).glob('libstd-*.rlib')
    assert sha(std.read_bytes()) == '2f4c8945547a8487dd6a5bf38cd94167a3566876006b9abda7544ba9825b9a95'
    for stem, extra in [('direct', []), ('wrapper', ['--cfg', 'wrapper'])]:
        with tempfile.TemporaryDirectory() as folder:
            # Extract the saved object before linking. No executable is used.
            subprocess.run(cmd + [
                '--target', TRIPLE, '--edition=2021', '--crate-type=cdylib',
                '--crate-name', 'ek', '-C', 'save-temps', '-C', 'linker=/usr/bin/true',
                '-C', 'codegen-units=1', '-C', 'lto=thin', '-C', 'opt-level=3',
                '--out-dir', folder, *extra, 'probe.rs',
            ], check=True, cwd=HERE)
            obj, = Path(folder).glob('ek.ek.*.rcgu.o')
            assert obj.read_bytes() == (HERE / (stem + '.o')).read_bytes(), stem


def decode(stem):
    """Read the type-selected function and all name relocations from rustc."""
    data = (HERE / (stem + '.o')).read_bytes()
    elf = ELFFile(io.BytesIO(data))
    assert elf['e_machine'] == 'EM_X86_64' and elf['e_type'] == 'ET_REL'
    syms = elf.get_section_by_name('.symtab')
    fn, = (x for x in syms.iter_symbols() if x['st_info']['type'] == 'STT_FUNC'
           and '2io5error' in x.name and '9ErrorKind' in x.name and x.name.endswith('5Debug3fmt'))
    code = elf.get_section(fn['st_shndx'])
    assert fn['st_value'] == 0 and fn['st_size'] == len(code.data()) == 44

    def relocs(section):
        table = elf.get_section_by_name('.rela' + section.name)
        assert elf.get_section(table['sh_info']).name == section.name
        for row in table.iter_relocations():
            symbol = syms.get_symbol(row['r_info_sym'])
            yield (row['r_offset'], row['r_info_type'], row['r_addend'] + symbol['st_value'],
                   elf.get_section(symbol['st_shndx']))

    anchor, = syms.get_symbol_by_name('ERROR_KIND_DEBUG')
    addr, = relocs(elf.get_section(anchor['st_shndx']))
    assert addr[:3] == (0, 1, 0) and addr[3].name == code.name
    fields = list(relocs(code))
    direct = stem == 'direct'
    assert [(off, ty, a) for off, ty, a, _ in fields] == [
        (6 if direct else 9, 2, -4), (17 if direct else 20, 2, -4)]
    lengths = fields[0][-1].data()
    offsets = fields[1][-1]
    sizes = struct.unpack('<42Q', lengths)
    stride = 4 if direct else 8
    assert offsets.data() == bytes(stride * len(sizes))
    names, entries = [], []
    for i, (size, entry) in enumerate(zip(sizes, relocs(offsets), strict=True)):
        off, ty, add, sec = entry
        assert (off, ty) == (stride * i, 2 if direct else 1)
        # Named constants or a section reference plus its local byte offset.
        local = add - (off if direct else 0)
        pooled = bool(sec['sh_flags'] & 0x10)  # SHF_MERGE
        if pooled:
            assert sec['sh_entsize'] == size and local % size == 0
        else:
            assert local == 0 and len(sec.data()) == size
        assert sec.name.startswith('.rodata.') and 0 <= local <= len(sec.data()) - size
        names.append(sec.data()[local:local + size])
        entries.append((off, add - local, pooled))
    assert len(set(names)) == 42 and (names[0], names[-1]) == (b'NotFound', b'Uncategorized')
    return code.data(), [(o, a) for o, _, a, _ in fields], lengths, names, entries, fn.name


def delta(a, b):
    return [i for i, (x, y) in enumerate(zip(a, b, strict=True)) if x != y]


def read_at(section):
    base, data = section

    def read(address, count):
        if not isinstance(address, int) or not isinstance(count, int) or isinstance(count, bool):
            raise ValueError("non-integer read")
        at = address - base
        if not 0 <= at <= at + count <= len(data):
            raise ValueError(hex(address))
        return data[at:at + count]
    return read


def predict(text, rodata, compiled):
    """No access to the node file, formatter bytes, table bytes or previous candidate."""
    get, ro = read_at(text), read_at(rodata)
    raw, fields, lengths, names, entries, _ = compiled

    def lea(pc, reg):
        ins = get(pc, 7)
        assert ins[:3] == bytes([0x48, 0x8d, reg])
        return pc + 7 + struct.unpack_from('<i', ins, 3)[0]

    def peer(pc, expected):
        # A forwarded reference adds one indirection before the switch.
        assert get(pc, 6) == bytes.fromhex('488b070fb600')
        assert get(pc + 13, 4) == bytes.fromhex('488b14c1')
        assert get(pc + 24, 23) == raw[21:]
        a, b = lea(pc + 6, 0x0d), lea(pc + 17, 0x0d)
        n = len(expected)
        assert b == a + n * 8 and ro(a, 8 * n) == b''.join(struct.pack('<Q', len(s)) for s in expected)
        addresses = [b + x for x, in struct.iter_unpack('<i', ro(b, 4 * n))]
        assert [ro(t, len(s)) for s, t in zip(expected, addresses)] == expected
        return a, b, addresses

    after, _, _ = peer(NEXT, [b'User', b'Library', b'Remote'])
    relative = after - len(entries) * 4
    sizes = relative - len(lengths)
    twins = [peer(pc, names) for pc in PEERS]
    left = lea(0x17A073B, 0x35)
    assert get(0x17A0742, 5) == bytes.fromhex('ba05000000') and ro(left, 5) == b'Error'
    right = lea(0x17A0BB4, 0x3d)
    assert ro(right, 34) == b'FieldSet corrupted (this is a bug)'
    cursor = left + 5
    table, rows = bytearray(), []
    for i, (name, (off, add, pooled)) in enumerate(zip(names, entries, strict=True)):
        t, u = [r[2][i] for r in twins]
        assert pooled == (t == u)
        if pooled:
            addr, rule = t, 'shared by both peers'
        else:
            addr, rule = cursor, 'next packed local name'
            cursor += len(name)
        assert ro(addr, len(name)) == name
        value = addr + add - (relative + off)
        table.extend(struct.pack('<i', value))
        rows.append(dict(index=i, name=name.decode('ascii'), size=len(name), peers=[hex(t), hex(u)],
                         rule=rule, offset=off, addend=add, destination=hex(addr), signed_i32=value))
    assert cursor == right and len({r['destination'] for r in rows}) == 42
    assert [r['index'] for r in rows if r['peers'][0] == r['peers'][1]] == [0, 1, 9, 22, 30]
    code, fixes = bytearray(raw), []
    for (off, add), target in zip(fields, (sizes, relative), strict=True):
        assert raw[off:off + 4] == bytes(4)
        value = target + add - (START + off)
        struct.pack_into('<i', code, off, value)
        fixes.append(dict(offset=off, addend=add, destination=hex(target), signed_i32=value))
    return bytes(code), bytes(table), sizes, relative, fixes, rows, [r[:2] for r in twins]


def run(root, write):
    sys.path.insert(0, str(root / 'tools'))
    from fde_extents import eh_frame_records

    original = (root / 'artifacts/node/115/hl-node').read_bytes()
    assert sha(original) == NODE
    elf = ELFFile(io.BytesIO(original))

    def section(name):
        part = elf.get_section_by_name(name)
        return part['sh_addr'], part.data()

    fdes = [r for r in eh_frame_records(original)[1] if r['start'] in WITNESSES]
    assert len(fdes) == len(WITNESSES)
    assert {r['start']: r['end'] - r['start'] for r in fdes} == WITNESSES
    assert [r['fde'] for r in fdes if r['start'] == START] == [0xcd07c8]
    vt = 0x64196b8
    assert read_at(section('.data.rel.ro'))(vt, 32) == struct.pack('<QQQQ', 0, 1, 1, 0)
    dynamic = struct.iter_unpack('<QQq', section('.rela.dyn')[1])
    assert [r for r in dynamic if vt <= r[0] < vt + 32] == [(vt + 24, 8, START)]

    text, rodata = section('.text'), section('.rodata')
    direct, wrapper = decode('direct'), decode('wrapper')
    raw, fields, lengths, names, _, symbol = direct
    assert wrapper[2:4] == direct[2:4] and wrapper[-1] == symbol

    def blank(part, lo, hi):
        base, data = part
        assert base <= lo < hi <= base + len(data)
        return base, data[:lo - base] + bytes(hi - lo) + data[hi - base:]

    # Known validation ranges only. Destination calculation uses adjacent peers.
    result = predict(blank(text, START, START + 44), blank(rodata, 0x4992d8, 0x4994d0), direct)
    code, table, sizes, relative, fixes, rows, twins = result
    assert (sizes, relative, relative + len(table)) == (0x4992d8, 0x499428, 0x4994d0)
    want = read_at(text)(START, 44)
    ro = read_at(rodata)
    assert (code, lengths, table) == (want, ro(sizes, 336), ro(relative, 168))

    # Exhaust all length vectors in .rodata. Equal lengths alone are ambiguous.
    hits, valid = [], []
    pos = rodata[1].find(lengths)
    while pos != -1:
        a = rodata[0] + pos
        b = a + len(lengths)
        hits.append(a)
        try:
            mapped = [ro(b + off, len(s)) for s, (off,) in
                      zip(names, struct.iter_unpack('<i', ro(b, 168)), strict=True)]
            if mapped == names:
                valid.append(a)
        except ValueError:
            pass
        pos = rodata[1].find(lengths, pos + 1)
    assert len(hits) == 7 and valid == sorted([sizes, twins[0][0], twins[1][0]])

    prior = root / 'research/work-items/RE-009-i3910-storage-relocations-raw-equal/placed.bin'
    old = prior.read_bytes()[6682:6726]
    assert sha(old) == 'be26d8cb831eb68dac752292bf0416fd6303a387db988975b2740be1521b4a43'
    span = [i for off, _ in fields for i in range(off, off + 4)]
    assert delta(raw, want) == delta(old, want) == span
    bad_wrapper = delta(wrapper[0], want)
    alternate = {i for off, _ in wrapper[1] for i in range(off, off + 4)}
    assert set(bad_wrapper) - alternate
    wrong = []
    for j, (off, add) in enumerate(fields):
        for pair in twins:
            trial = bytearray(code)
            struct.pack_into('<i', trial, off, pair[j] + add - (START + off))
            diff = delta(trial, want)
            assert diff and set(diff) <= set(range(off, off + 4))
            wrong.append(dict(offset=off, other=hex(pair[j]), changed=diff))

    def bit_checks(candidate, observed):
        count = 0
        for i in range(8 * len(candidate)):
            bad = bytearray(candidate)
            bad[i // 8] ^= 1 << (i % 8)
            assert bad != observed
            count += 1
        return count

    rejected = bit_checks(code, want) + bit_checks(table, ro(relative, 168))
    assert rejected == 1696
    records = dict(target_sha256=NODE, symbol=symbol, start=hex(START), fdes=fdes,
                   vtable_slot=hex(vt + 24), peers=[hex(v) for v in PEERS], following=hex(NEXT),
                   length_vectors=list(map(hex, hits)), valid_pairs=list(map(hex, valid)),
                   unlinked_hex=raw.hex(), unlinked_diff=span, prior_hex=old.hex(),
                   prior_diff=delta(old, want), wrapper_hex=wrapper[0].hex(),
                   wrapper_diff=bad_wrapper, wrapper_nonreloc_diff=sorted(set(bad_wrapper) - alternate),
                   pc32=fixes, signed_table=rows, wrong_destinations=wrong, rejected_bits=rejected,
                   placed_sha256=sha(code), lengths_sha256=sha(lengths), relative_sha256=sha(table))
    log = (
        f'node115 {NODE}\n'
        f'FDE 0xcd07c8 [0x17a08d0,0x17a08fc) vtable +24 -> {START:#x}\n'
        f'ErrorKind Debug direct {sha(raw)} raw diff {span}\n'
        f'prior {sha(old)} raw diff {delta(old, want)}\n'
        f'wrapper {sha(wrapper[0])} non-field diff {sorted(set(bad_wrapper) - alternate)}\n'
        f'length vectors {len(hits)} complete signed tables {len(valid)} shared 5 packed 37\n'
        f'{sizes:#x} 336/336 {sha(lengths)}\n'
        f'{relative:#x} 168/168 {sha(table)}\n'
        f'{START:#x} 44/44 {sha(code)}\n'
        f'wrong peer operands rejected {len(wrong)} single-bit corruptions rejected {rejected}\n'
    )
    for name, data in [('placed.bin', code), ('relative.bin', table),
                       ('records.json', (json.dumps(records, indent=2) + '\n').encode()),
                       ('offline.log', log.encode())]:
        if write:
            (HERE / name).write_bytes(data)
        else:
            assert (HERE / name).read_bytes() == data, name
    print(log, end='')


if __name__ == '__main__':
    if not __debug__:
        raise SystemExit('Assertions must be enabled')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=HERE.parents[2])
    parser.add_argument('--rebuild', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    if args.rebuild:
        rebuild()
    run(args.root, args.write)
