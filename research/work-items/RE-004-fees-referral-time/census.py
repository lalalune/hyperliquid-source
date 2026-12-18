"""RE-004 #3913. Rebuild the one-key referred-user history value serializer."""
from pathlib import Path
import json
import capstone
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT / 'tools'), str(HERE.parent / 'RE-004-node115-fee-day-parent-owned-rmp')]
import fees_credit_distribution_115 as target
import verify as rmp
from elftools.elf.elffile import ELFFile

START = 0x5197c10
SIZE = 278
TWIN = 0x2766d10
CALLS = dict(write_map_len=0x57ce100, write_array_len=0x57ceba0,
             write_str=0x57cf860, collect_str=0x5307510)


def extract(build):
    directory = ROOT / f'work/referral-time/{build}/out/release/deps'
    objects = sorted(directory.glob('*tracker-*.rcgu.o.rcgu.o'))
    candidates = [f for o in objects for f in rmp.functions(o.read_bytes(), 'Timed')]
    assert sorted(len(f['body']) for f in candidates) == [278, 343]
    fn, = [f for f in candidates if len(f['body']) == SIZE]
    fields = []
    for rel in fn['relocations']:
        off = rel['offset']
        assert fn['body'][off:off+4] == bytes(4) and rel['addend'] == -4
        field = dict(offset=off, width=4, kind=rel['kind'], addend=-4)
        if rel['kind'] == 2:
            assert rel['symbol_bytes'] == b't'
            field.update(label='data', data_hex='74')
        else:
            assert rel['kind'] == 4 and fn['body'][off-1] == 0xe8
            label, = [name for name in CALLS if name in rel['symbol']]
            field.update(label=label, symbol=rel['symbol'])
        fields.append(field)
    assert [f['offset'] for f in fields] == [71, 113, 147, 160, 197]
    frames = []
    for path in objects:
        with path.open('rb') as fp:
            elf = ELFFile(fp)
            syms = elf.get_section_by_name('.symtab')
            reloc = elf.get_section_by_name('.rela.eh_frame')
            if not reloc:
                continue
            for rel in reloc.iter_relocations():
                sym = syms.get_symbol(rel['r_info_sym'])
                idx = sym['st_shndx']
                if not isinstance(idx, int) or elf.get_section(idx).name != '.text.' + fn['symbol']:
                    continue
                assert rel['r_info_type'] == 2 and rel['r_addend'] == 0
                data = elf.get_section_by_name('.eh_frame').data()
                start = rel['r_offset'] - 8
                frame = data[start:start+72]
                cie = start + 4 - int.from_bytes(frame[4:8], 'little')
                frames.append((frame, data[cie:cie+24]))
    unwind, = frames
    return fn['body'], fn['symbol'], fields, unwind


def callee_report(build, fields, img, fs):
    # Follow actual undefined symbols from the tracker object through the
    # post-LTO objects instead of matching a helper by size alone.
    refs = {f['symbol']: CALLS[f['label']] for f in fields if f['kind'] == 4}
    directory = ROOT / f'work/referral-time/{build}/out/release/deps'
    reports = {}
    for obj in sorted(directory.glob('*.rcgu.o.rcgu.o')):
        with obj.open('rb') as fp:
            elf = ELFFile(fp)
            syms = elf.get_section_by_name('.symtab')
            for sym in syms.iter_symbols():
                if sym.name not in refs or sym['st_shndx'] == 'SHN_UNDEF':
                    continue
                va = refs[sym.name]
                frame = fs.range_of(va)
                assert frame['start'] == va and sym.name not in reports
                sec = elf.get_section(sym['st_shndx'])
                raw = sec.data()
                assert len(raw) == sym['st_size'] and sym['st_value'] == 0
                row = dict(frame=frame, compiled=len(raw), target=frame['end']-va,
                           object_sha256=rmp.sha(raw))
                reports[sym.name] = row
                if va != CALLS['collect_str']:
                    assert len(raw) != row['target']
                    continue
                assert len(raw) == row['target'] == 337
                dests = [0x64a46e0, 0x64e1158, 0x64e1160, 0x57cf860, 0x64df4a0,
                         0x920602, 0x64a4728, 0x64a4710, 0x64df6a0, 0x64df4a0, 0x63f0a50]
                placed = bytearray(raw)
                rows = []
                rels = elf.get_section_by_name('.rela'+sec.name).iter_relocations()
                for rel, dest in zip(rels, dests, strict=True):
                    off = rel['r_offset']
                    kind = rel['r_info_type']
                    assert rel['r_addend'] == -4 and raw[off:off+4] == bytes(4) and kind in (2,4,9)
                    struct.pack_into('<i', placed, off, dest-va-off-4)
                    rows.append(dict(offset=off, kind=kind, symbol=syms.get_symbol(rel['r_info_sym']).name,
                                     destination=dest))
                assert refs[rows[3]['symbol']] == CALLS['write_str']
                assert 'NaiveDate' in rows[1]['symbol'] and 'NaiveTime' in rows[2]['symbol']
                dst = img.read(va, len(raw))
                assert placed == dst
                row.update(fields=rows, object_hex=raw.hex(), target_hex=dst.hex(),
                           raw_equal=sum(a == b for a,b in zip(raw,dst)))
    assert reports.keys() == refs.keys()
    return reports


def main():
    image = (ROOT / target.BINARY).read_bytes()
    print('node #115', target.check_digest(image))
    img = target.Image(image)
    fs = target.Fdes(img)
    assert img.read(0x9290f0, 15) == b'referrer_states'
    assert img.read(0x56799f3, 7) == b'\x48\x8d\x35' + struct.pack('<i', 0x9290f0-0x56799fa)
    assert img.read(0x5febd6, 15) == b'referrer_states'
    assert img.read(0x28b7e27, 7) == b'\x48\x8d\x35' + struct.pack('<i', 0x5febd6-0x28b7e2e)
    dis = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    edges = []
    for chain, first in [
        ([0x56795d0, 0x4da9070, 0x5279c20, 0x51981a0, 0x52bba60, START], 0x5679a1e),
        ([0x28b7cf0, 0x2d55e70, 0x220f5b0, 0x2766e30, 0x223f4f0, TWIN], 0x28b7e52),
    ]:
        assert img.read(first-13, 13) == bytes.fromhex('498db7f80000004889e74c89f2')
        for caller, dest in zip(chain, chain[1:]):
            frame = fs.range_of(caller)
            assert frame['start'] == caller
            raw = img.read(caller, frame['end']-caller)
            site, = [i.address for i in dis.disasm(raw, caller)
                     if i.mnemonic == 'call' and i.bytes[:1] == b'\xe8'
                     and i.address + 5 + struct.unpack_from('<i', i.bytes, 1)[0] == dest]
            if caller == chain[0]:
                assert site == first
            assert target.callers(img, fs, dest) == [caller]
            edges.append(dict(caller=frame, site=site, target=dest))
            print(hex(caller), hex(site), '->', hex(dest))
    body, symbol, fields, unwind = extract('a')
    assert (body, symbol, fields, unwind) == extract('b')
    frame, cie = unwind
    addr = fs.range_of(START)['fde']
    linked = img.read(addr, 72)
    assert frame[:4] == linked[:4] == struct.pack('<I', 68)
    assert frame[8:12] == bytes(4) and frame[12:] == linked[12:]
    assert cie == img.read(addr+4-int.from_bytes(linked[4:8], 'little'), 24)
    print(hex(addr), 'CIE equal, FDE equal outside the CIE and initial PC references')
    unit = dict(start=START, length=SIZE, calls=CALLS, data={'74': 0x91e568}, twins=[TWIN])
    ends = {a: fs.range_of(a)['end'] for a in [START, TWIN, *CALLS.values(),
                                               0x25e7670, 0x25e7940, 0x25e8750, 0x227e960]}
    assert ends[START] == START+SIZE
    for a in ends:
        assert fs.range_of(a)['start'] == a
    dst, result, bound = rmp.check_window(rmp.image_reader(image), ends, unit, body, fields)
    placed = bytearray(body)
    for r in bound:
        struct.pack_into('<i', placed, r['offset'], r['symbol_va']-START-r['offset']-4)
    assert placed == dst
    print('0x5197c10 two builds agree;', result['raw_equal_bytes'], 'of 278 raw; five fields bound')
    print('278 low-bit changes rejected; owned writer 343 bytes')
    twin = img.read(TWIN, SIZE)
    twin_unit = dict(start=TWIN, length=SIZE, data={'74': 0x5f6edc},
                     calls=dict(write_map_len=0x25e7670, write_array_len=0x25e7940,
                                write_str=0x25e8750, collect_str=0x227e960))
    _, twin_result, twin_bound = rmp.check_window(rmp.image_reader(image), ends, twin_unit, body, fields)
    print('0x2766d10', twin_result['raw_equal_bytes'], 'of 278 raw; 278 low-bit changes rejected')
    rmp.twin_report(img.read, ends, unit, bound)
    record = dict(start=START, length=SIZE, frame=fs.range_of(START), target_hex=dst.hex(),
                  target_body_sha256=rmp.sha(dst), source_body_sha256=rmp.sha(body),
                  symbol=symbol, relocations=bound, result=result,
                  object_fde=frame.hex(), target_fde=linked.hex(), cie=cie.hex())
    callees = callee_report('a', fields, img, fs)
    assert callees == callee_report('b', fields, img, fs)
    for row in callees.values():
        print(hex(row['frame']['start']), row['compiled'], 'vs', row['target'],
              'bytes, raw equal', row.get('raw_equal', 'uncompared'))
    doc = dict(target_sha256=target.SHA256, callees=callees, records=[record], chain=edges,
               twin=dict(target_hex=twin.hex(), result=twin_result, fields=twin_bound),
               callee_extents={hex(a): ends[a]-a for a in CALLS.values()})
    for name, data in [('census.json', (json.dumps(doc, indent=2)+'\n').encode()), ('bodies.bin', body)]:
        if sys.argv[1:] == ['--write']:
            (HERE / name).write_bytes(data)
        assert (HERE / name).read_bytes() == data


if __name__ == '__main__':
    main()
