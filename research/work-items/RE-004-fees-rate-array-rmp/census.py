"""RE-004 #3913. FeeRateMapSerde fixed arrays, node 115, x86-64 ELF VAs."""
import json
from pathlib import Path
import runpy
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / 'RE-004-fees-rate-tuple'
WORK = ROOT / 'work/fees-rate-array'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress
from elftools.elf.elffile import ELFFile

# Preserve the two stable registry IDs when replacing their extent mismatches.
WINDOW_PREFIX = 'node115-fees-rate-tuple-'
OWN, REF, SHORT, TWIN = 0x52f6ef0, 0x52f88e0, 0x226b810, 0x2276490
LABELS = {OWN: 'owned', REF: 'borrowed inline header', SHORT: 'borrowed outline header'}
ERROR = b'expected i8 and bytes'
DATA = {0x9205ed, 0x5e90b9}
A, F, B = 0x25e7940, 0x25e85a0, 0x22997f0
DEST = {
    OWN: [0x4e38010, 0x5325140, 0x9205ed] + [0x5963a10]*8,
    REF: [0x4e380c0]*5 + [0x5324f50, 0x9205ed] + [0x5963650, 0x5963a10]*2,
    SHORT: [A, F, A, F, F, F, F, B, 0x5e90b9],
    TWIN: [0x25e84f0, 0x22999e0, 0x5e90b9] + [0x231e050]*8,
}
GROW, RES, FREE, MEM, UNWIND = 0x231dc90, 0x231e050, 0x64df4a0, 0x64df508, 0x63f0a50
PEERS = {
    F: [GROW, GROW, RES, RES],
    B: [0x25e7d40, A, GROW, RES, FREE, MEM, FREE, FREE, UNWIND],
    0x25e84f0: [RES, RES],
    0x22999e0: [0x25e80c0, 0x25e7c10, MEM, FREE, FREE, RES, FREE, UNWIND],
    RES: [0x64df498, GROW, 0x64df498],
}
LENGTH = {OWN: 772, REF: 676, SHORT: 384, TWIN: 772}


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    data, evidence = base+'/bodies.bin', base+'/census.json'
    windows = []
    for i, (va, r) in enumerate(zip(LABELS, records, strict=True)):
        assert r['start'] == va and r['end'] == va + LENGTH[va] and r['result']['relocation_qualified']
        windows.append(dict(
            id=WINDOW_PREFIX + format(va, 'x'), target='node115', component='fees',
            dependency='vendored-crates', label='rmp-serde FeeRateMapSerde array, ' + LABELS[va],
            start=va, end=r['end'], target_body_sha256=r['target_body_sha256'],
            source_kind='Rust 1.95.0 ThinLTO rmp-serde 1.3.0',
            boundary_basis='Complete #115 FDE and post-ThinLTO serialize_newtype_struct STT_FUNC',
            source=dict(path=data, encoding='binary', offset=r['source_offset'], length=LENGTH[va],
                        body_sha256=r['source_body_sha256']),
            evidence=evidence, relocations=dict(path=evidence, pointer=['records', i, 'relocations'])))
    return dict(windows=windows, evidence_sha256={data: bodies_sha, evidence: census_sha})


def place(va, code, fields):
    linked = bytearray(code)
    for f in fields:
        o = f['offset']
        struct.pack_into('<i', linked, o, f['symbol_va'] + f['addend'] - va - o)
    return bytes(linked)


def objects(directory):
    out = {}
    binary = directory.parent / 'hl_node115_stake_rmp'
    exe, = [x for x in directory.glob('hl_node115_stake_rmp-*') if '.' not in x.name and x.samefile(binary)]
    for path in sorted(directory.glob(exe.name+'.hl_node115_stake_rmp.*.rcgu.o')):
        elf = ELFFile(path.open('rb'))
        for sym in elf.get_section_by_name('.symtab').iter_symbols():
            if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                assert sym.name not in out, sym.name
                sec = elf.get_section(sym['st_shndx'])
                out[sym.name] = elf, sym, sec
    return out


def fields_of(obj):
    elf, sym, sec = obj
    assert sym['st_value'] == 0 and len(sec.data()) == sym['st_size']
    table = elf.get_section_by_name('.symtab')
    for r in elf.get_section_by_name('.rela'+sec.name).iter_relocations():
        ref = table.get_symbol(r['r_info_sym'])
        name = ref.name
        k, off = r['r_info_type'], r['r_offset']
        assert r['r_addend'] == -4 and sec.data()[off:off+4] == bytes(4)
        if not name:
            data = elf.get_section(ref['st_shndx'])
            assert k == 2 and ref['st_value'] == 0 and data.data() == ERROR
            name = data.name
        yield dict(offset=off, kind=k, width=4, symbol=name, addend=-4)


def compare(copy, limit, img, fs, prior, old):
    defs = objects(WORK / f'{copy}-{limit}/out/release/deps')
    sha = prior['sha']
    roles = dict(prior['LABELS'])
    roles.update({GROW: 'finish_grow', 0x25e7d40: 'write_bin_len',
                  0x25e80c0: 'write_bin_len', 0x25e7c10: 'write_array_len',
                  A: 'write_array_len', F: 'write_f64', B: 'SerializeTuple$GT$3end',
                  0x25e84f0: 'write_f64', 0x22999e0: 'SerializeTuple$GT$3end',
                  0x231e050: 'do_reserve_and_handle'})
    rows, helpers = [], {}
    for va in ([OWN, REF] if limit == 100 else [SHORT, TWIN]):
        n = LENGTH[va]
        obj, = [obj for name, obj in defs.items() if 'serialize_newtype_struct' in name
                and obj[1]['st_size'] == n]
        elf, sym, sec = obj
        code = sec.data()
        frame = fs.range_of(va)
        assert frame['start'] == va and frame['end'] == va+n
        dst = img.read(va, n)
        insns = prior['instructions'](img, fs, va)
        refs = [i for i in insns if i.mnemonic == 'call' or 'rip' in i.op_str]
        fields = list(fields_of(obj))
        for f, insn, addr in zip(fields, refs, DEST[va], strict=True):
            name = f['symbol']
            assert va + f['offset'] + 4 == insn.address + insn.size
            if addr in DATA:
                assert f['kind'] == 2 and name.startswith('.rodata.')
                assert insn.mnemonic == 'lea' and insn.address+7+insn.disp == addr
                assert img.read(addr, len(ERROR)) == ERROR
            else:
                assert f['kind'] == 4 and roles[addr] in name
                assert insn.bytes[0] == 0xe8 and insn.operands[0].imm == addr
                if addr in helpers:
                    assert helpers[addr]['symbol'] == name
                else:
                    helper = defs[name]
                    h = helper[2].data()
                    hf = fs.range_of(addr)
                    assert hf['start'] == addr
                    raw = img.read(addr, hf['end']-addr)
                    fields_h = list(fields_of(helper))
                    record = dict(symbol=name, frame=hf, source_hex=h.hex(), target_hex=raw.hex(),
                                  fields=fields_h)
                    if limit == 100:
                        previous = old[addr]
                        assert h.hex() == previous['source_hex'] and raw.hex() == previous['target_hex']
                        for field, p in zip(fields_h, previous['object_fields'], strict=True):
                            assert all(field[k] == p[k] for k in ('kind', 'offset', 'addend'))
                            d = p['destination']
                            assert roles[d] in field['symbol']
                            field['symbol_va'] = d
                        assert place(addr, h, fields_h) == raw
                        record['unwind'] = prior['unwind'](helper[0], helper[1], hf, img, True)
                    elif addr in PEERS:
                        for field, d in zip(fields_h, PEERS[addr], strict=True):
                            assert roles[d] in field['symbol']
                            assert field['kind'] == (9 if d in (FREE, MEM, 0x64df498) else 4)
                            field['symbol_va'] = d
                        assert place(addr, h, fields_h) == raw
                        record['unwind'] = prior['unwind'](helper[0], helper[1], hf, img, True)
                    else:
                        assert addr == A and len(h) == 670 and len(raw) == 713
                        alternate = ROOT/'research/work-items/RE-002-node115-rmp-encode-link/linked-code.bin'
                        assert alternate.read_bytes()[3255:3255+713] == raw
                    helpers[addr] = record
            f['symbol_va'] = addr
        stats = byte_progress.compare(code, dst, fields)
        linked = place(va, code, fields)
        assert stats['relocation_qualified'] and linked == dst
        for i, field in enumerate(fields):
            moved = fields[:]
            moved[i] = dict(field, symbol_va=field['symbol_va']+1)
            assert place(va, code, moved) != dst
        for bit in range(8*n):
            changed = bytearray(dst)
            changed[bit//8] ^= 1 << (bit%8)
            assert linked != changed
        assert img.read(va-1, n) != linked != img.read(va+1, n)
        mask = {i for f in fields for i in range(f['offset'], f['offset']+4)}
        twins = [v for v in fs.starts if img.read(v,16) == code[:16] and fs.range_of(v)['end'] == v+n
                 and all(i in mask or x == y for i,(x,y) in enumerate(zip(code, img.read(v,n))))]
        assert twins == ([TWIN, OWN] if n == 772 else [va]), twins
        rows.append(dict(start=va, end=va+n, frame=frame, symbol=sym.name, import_limit=limit,
                         source_body_sha256=sha(code), source_hex=code.hex(), target_body_sha256=sha(dst),
                         target_hex=dst.hex(), result=stats, relocations=fields, shapes=twins,
                         unwind=prior['unwind'](elf, sym, frame, img, True)))
    return rows, helpers


def main():
    if not __debug__:
        raise RuntimeError('requires assertions')
    prior = runpy.run_path(str(PRIOR/'census.py'))
    target = prior['target']
    blob = (ROOT/target.BINARY).read_bytes()
    print('node #115', target.check_digest(blob))
    img = target.Image(blob)
    fs = target.Fdes(img)
    old = {r['start']: r for r in json.loads((PRIOR/'census.json').read_bytes())['helpers']}
    records, helpers, data = [], {}, bytearray()
    for limit in (100, 75):
        rows, group = compare('a', limit, img, fs, prior, old)
        assert (rows, group) == compare('b', limit, img, fs, prior, old)
        helpers.update(group)
        for r in rows:
            va = r['start']
            if va in (OWN, REF):
                sites = prior['xrefs'](img, fs, va)
            else:
                sites = []
                parents = ([0x2764f60, 0x2765730, 0x28b64a0, 0x28b84f0] if va == SHORT
                           else [0x2764c10, 0x28b5d90, 0x28b7fa0])
                assert target.callers(img, fs, va) == parents
                for p in parents:
                    seq = prior['instructions'](img, fs, p)
                    for j, i in enumerate(seq):
                        if i.mnemonic != 'call' or i.bytes[0] != 0xe8 or i.operands[0].imm != va:
                            continue
                        pre = seq[j-5:j]
                        lea = pre[0]
                        assert lea.bytes[:3] == b'\x48\x8d\x15' and lea.address+7+lea.disp == 0x5f70d5
                        assert pre[3].bytes == bytes.fromhex('b90f000000') and pre[2].op_str.startswith('r8, ')
                        sites.append(dict(parent=fs.range_of(p), site=i.address, source=pre[2].op_str,
                                          setup=img.read(lea.address, i.address+5-lea.address).hex()))
                assert len(sites) == (5 if va == SHORT else 4)
            r['xrefs'] = sites
            assert img.read(0x929be6 if limit == 100 else 0x5f70d5, 15) == b'FeeRateMapSerde'
            print(hex(va), r['result']['raw_equal_bytes'], '/', LENGTH[va], 'raw,',
                  len(r['relocations']), 'fields,', len(sites), 'sites,', LENGTH[va]*8, 'bits rejected',
                  'excluded twin' if va == TWIN else 'selected')
            if va == TWIN:
                twin = r
                assert r['source_hex'] == records[0]['source_hex']
                assert helpers[0x25e84f0]['source_hex'] != helpers[0x4e38010]['source_hex']
                continue
            r['source_offset'] = len(data)
            data.extend(bytes.fromhex(r['source_hex']))
            records.append(r)
    for addr, row in helpers.items():
        print(hex(addr), 'helper source/target', len(row['source_hex'])//2, len(row['target_hex'])//2,
              'placed' if 'unwind' in row else 'extent mismatch, independent linked body checked')
    assert set(old) <= set(helpers)
    print('Two builds per profile agree. Selected bytes', len(data))
    doc = dict(target_sha256=target.SHA256, records=records, excluded=twin, helpers=helpers)
    for name, body in [('bodies.bin', data), ('census.json', (json.dumps(doc, indent=2, sort_keys=True)+'\n').encode())]:
        if sys.argv[1:] == ['--write']:
            (HERE/name).write_bytes(body)
        assert (HERE/name).read_bytes() == body


if __name__ == '__main__':
    main()
