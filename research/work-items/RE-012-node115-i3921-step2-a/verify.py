# SPDX-License-Identifier: MIT
"""Replay on the locked Rust harness and the #115 ELF as data. See README."""
import json
import platform
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile
from build import W, P, old, sha, library, inputs, native
from traces import x, VA, SCALE, ADDRESS, CASES, Runner
from byte_progress import compare

if not __debug__:
    raise SystemExit('requires assertions')
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True
END, ROW, CALLER = 0x2c80666, 0x514d080, 0x2370ff0
ROOT = str(P.relative_to(P.parents[2]))
RECORD = '--record' in sys.argv


def retain(name, data):
    if not isinstance(data, bytes):
        data = (json.dumps(data, indent=2) + '\n').encode()
    if RECORD:
        (P / name).write_bytes(data)
    else:
        assert (P / name).read_bytes() == data, name


def dis(code, va=VA):
    ins = list(MD.disasm(code, va))
    assert sum(i.size for i in ins) == len(code)
    starts = {i.address for i in ins}
    for i in ins:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].imm in starts
    return ins


def refs(ins):
    for i in ins:
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            assert i.imm_size == 4
            yield i.address+i.imm_offset, 4, i.operands[0].imm
        for op in i.operands:
            if op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                # Capstone 5 reports disp_size 2 on 66-prefixed MOVAPD.
                # Check the actual trailing disp32 against the decoded operand.
                assert i.size - i.disp_offset == 4 and struct.unpack("<i", i.bytes[-4:])[0] == op.mem.disp
                yield i.address+i.disp_offset, 9 if i.mnemonic == 'call' else 2, i.address+i.size+i.disp


def extract(obj, name):
    with obj.open('rb') as f:
        e = ELFFile(f)
        table = e.get_section_by_name('.symtab')
        sym, = (s for s in table.iter_symbols() if name in s.name and s['st_info']['type'] == 'STT_FUNC')
        sec = e.get_section(sym['st_shndx'])
        code = sec.data()
        assert sym['st_value'] == 0 and sym['st_size'] == len(code)
        assert sec.name == '.text.' + sym.name
        rows = []
        for rel in e.get_section_by_name('.rela' + sec.name).iter_relocations():
            s = table.get_symbol(rel['r_info_sym'])
            label = s.name or e.get_section(s['st_shndx']).name
            r = dict(offset=rel['r_offset'], kind=rel['r_info_type'], symbol=label,
                     width=4, addend=rel['r_addend'])
            assert r['addend'] == -4 and code[r['offset']:r['offset']+4] == bytes(4)
            if label.startswith('.LCPI'):
                pool = e.get_section(s['st_shndx']).data()
                r['constant'] = pool[s['st_value']:s['st_value']+16].hex()
            rows.append(r)
        return sym.name, code, rows


def place(code, rows, va, destinations):
    new = bytearray(code)
    for r, dest in zip(rows, destinations, strict=True):
        off = r['offset']
        struct.pack_into('<i', new, off, dest+r['addend']-(va+off))
    return bytes(new)


def static(image):
    def read(va, n):
        off = image.offset(va)
        return image.blob[off:off+n]
    assert image.exact_fde(VA) == old.TWIN == (VA, END)
    assert image.exact_fde(ROW) == old.ROW == (ROW, 0x514d953)
    assert image.exact_fde(CALLER) == (CALLER, 0x23714de)
    calls = {hex(o-1): read(o-1, 5).hex() for o, k, dest in refs(dis(read(CALLER, 1262), CALLER))
             if k == 4 and dest == VA}
    assert list(calls) == ['0x2371089', '0x23712df']
    target = read(VA, END-VA)
    ins = dis(target)
    operands = list(refs(ins))
    # Linked role observations, in #115 instruction order. No displacement
    # from the target is injected into a compiler object.
    dest = [
        0x44e0810, 0x2db67b0, 0x24226c0, 0x7d3212, 0x648c5f8, 0x648b990,
        0x64df6a0, 0x5ed748, 0x64e7f28, 0x64e6dc0, 0x3cd80d0, 0x3913c60,
        0x64df480, 0x64df508, 0x5f1880, 0x451ce0, 0x451210, 0x450170,
        0x4599a0, 0x450e80, 0x644ca78, 0x64df830, 0x64768a8, 0x64df830,
        0x648ba50, 0x64e4ea8, 0x64768a8, 0x64df830, 0x648ba50, 0x64e4ea8,
        0x644ca60, 0x64df620, 0x7d3212, 0x648c598, 0x648ba38, 0x64df6a0,
        0x64df498, 0x6478258, 0x64df848, 0x44e0810, 0x64df4c0, 0x63f0a50,
        0x64df4a0, 0x63f0a50]
    assert [d for _, _, d in operands] == dest and len(ins) == 486
    slots = {d for _, kind, d in operands if kind == 9}
    dyn = {hex(s): [k, a, idx] for s, k, a, idx in image.relocations() if s in slots}
    assert len(dyn) == len(slots)
    with old.NODE.open('rb') as f:
        e = ELFFile(f)
        assert dyn['0x64df508'] == [6, 0, 7]
        assert e.get_section_by_name('.dynsym').get_symbol(7).name == 'memcpy'
        stub = read(0x63f0a50, 6)
        assert stub[:2] == b'\xff\x25'
        unwind = 0x63f0a56 + struct.unpack('<i', stub[2:])[0]
        rel, = [r for r in e.get_section_by_name('.rela.plt').iter_relocations()
                if r['r_offset'] == unwind]
        assert rel['r_info_type'] == 7 and unwind == 0x64ee178
        assert e.get_section_by_name('.dynsym').get_symbol(rel['r_info_sym']).name == '_Unwind_Resume'
    assert dyn['0x64e7f28'] == [8, 0x2f063f0, 0] and dyn['0x64e6dc0'] == [8, 0x3c43150, 0]
    locations = {hex(s): image.location(s, image.relative()) for s in
                 (0x648b990, 0x644ca78, 0x64768a8, 0x648ba50, 0x644ca60, 0x648ba38, 0x6478258)}
    assert locations['0x644ca78'] == ('info_server/src/f_types/position.rs', 63, 68)
    power = [1.]
    for _ in range(255):
        power.append(power[-1]*10.)
    for at in (0x5ed748, 0x5f1880):
        assert read(at, 2048) == struct.pack('<256d', *power)
    assert read(0x451ce0, 16) == struct.pack('<dd', 0., 1e6)
    print('FDE', hex(VA), hex(END), 'xrefs', calls, 'instructions', len(ins), 'references', len(dest))
    fdes = {}
    for va, at in ((VA, 0x118e550), (ROW, 0x1321ef4), (CALLER, 0x10fdf3c)):
        n, _, diff, size = struct.unpack('<IIii', read(at, 16))
        assert at+8+diff == va and image.exact_fde(va) == (va, va+size)
        fdes[hex(va)] = dict(fde=hex(at), length=size, frame=read(at, n+4).hex())
    record = dict(fdes=fdes, start=VA, end=END, file_offset=image.offset(VA), calls=calls,
                  body_sha256=sha(target), body=target.hex(), operands=operands,
                  slots=dyn, locations=locations)
    # The compiler uses the opposite constant lane and no isolated
    # scalar-million load. Preserve both discrepancies.
    dest[15] = SCALE
    del dest[18]
    return record, dest, Runner(image, target, ins)


def compare_build(image, label, expected, dest, target):
    obj = W / (label + '.o')
    func, raw, rows = extract(obj, '8call_mut17h')
    assert len(rows) == len(dest) == 43
    assert [(off-VA, k) for off, k, _ in refs(dis(raw))] == [(r['offset'], r['kind']) for r in rows]
    for r, d in zip(rows, dest):
        r['binding'] = hex(d)
        if 'constant' in r:
            data = bytes.fromhex(r['constant'])
            if d == SCALE:
                assert data == struct.pack('<dd', 1e6, 0.)
            else:
                n = 8 if d == 0x451210 else 16
                off = image.offset(d)
                assert data[:n] == image.blob[off:off+n]
    assert '5entry' in rows[1]['symbol'] and 'or_insert_with' in rows[2]['symbol']
    assert 'liquidation' in rows[8]['symbol'] and 'tiers' in rows[9]['symbol']
    linked = place(raw, rows, VA, dest)
    ins = dis(linked)
    assert [d for _, _, d in refs(ins)] == dest
    assert len(raw) != len(target) and raw != target and linked != target
    before = old.dis(old.NODE, *old.TWIN)
    after = old.dis(obj, symbol=func)
    delta = old.diff_count(before, after)
    assert delta == expected, (label, delta)
    # Independent standalone guard. Same raw bytes as the batch-3 object.
    _, standalone, rel = extract(obj, '12position_row17h')
    assert sha(standalone) == '3991c48c4492987b342868177e84b2210695bf3629aa070a65c1183cbe93b6c1'
    off = image.offset(ROW)
    twin = image.blob[off:off+2259]
    stats = compare(standalone, twin, rel)
    assert len(rel) == 47 and stats['relocation_qualified'] and stats['raw_equal_bytes'] == 2071
    assert place(standalone, rel, ROW, [d for _, _, d in refs(dis(twin, ROW))]) == twin
    print(label, len(raw), 'vs', len(target), 'instructions', len(ins), 'diff', delta,
          'raw and placed unmatched, standalone 2071/2259 raw, 2259/2259 reference-bound')
    # Retain the instruction comparison itself as well as both byte strings.
    for name, lines in [('target', before), (label, after)]:
        (W / (name+'.asm')).write_text('\n'.join(lines)+'\n', encoding="utf-8")
    changes = subprocess.run(['diff', 'target.asm', label+'.asm'], cwd=W,
                             capture_output=True, text=True)
    assert changes.returncode == 1
    assert sum(line.startswith(('<', '>')) for line in changes.stdout.splitlines()) == delta
    info = dict(normalized_diff=changes.stdout.splitlines(), library_hash=sha(library(label).encode()), object_hash=sha(obj.read_bytes()),
                function=func, raw=raw.hex(), raw_hash=sha(raw), placed=linked.hex(),
                placed_hash=sha(linked), relocations=rows, instructions=len(ins), diff=delta)
    return info, Runner(image, linked, ins)


def projection(result):
    if result == 'None' or result.startswith('panic@'):
        return result.split('@')[0]
    buf = bytes.fromhex(result)
    tag, px, flag, liq = struct.unpack_from('<4Q', buf)
    values = struct.unpack_from('<II9QB', buf, 56)
    return ' '.join(map(str, [px if tag else '-', liq if flag else '-', *values]))


def main():
    print(P.name, 'Linux x86-64 #115', SHA)
    print('Python', platform.python_version(), 'Capstone', cs.__version__, 'pyelftools', elftools.__version__)
    for tool in ('objdump', 'diff'):
        print(subprocess.check_output([tool, '--version'], text=True).splitlines()[0])
    image = x.load_image(expected=SHA)
    rec, destinations, oracle = static(image)
    target = bytes.fromhex(rec['body'])
    records = dict(sha256=SHA, base='3483a634ba9cdf32ecf21f2831f5073bf8270604',
                   inputs=inputs(), target=rec, builds={})
    records['compiler_sources'] = {n: sha((P/n).read_bytes()) for n in ('filtered.rs', 'fixtures.rs')}
    assert (W/'first.o').read_bytes() == (W/'second.o').read_bytes()
    machines = {}
    for label, diff in [('base', 193), ('then', 188), ('first', 175)]:
        info, machine = compare_build(image, label, diff, destinations, target)
        records['builds'][label] = info
        machines[label] = machine
    raw = bytes.fromhex(info['raw'])
    code = bytes.fromhex(info['placed'])
    assert len(raw) == 2248
    checks = []
    for a, b in [(0x2c7fdc9, 0x2c7fe1d), (0x2c7fe22, 0x2c7fe5a)]:
        part = target[a-VA:b-VA]
        found = {k: bytes.fromhex(v['raw']).find(part) for k, v in records['builds'].items()}
        assert found['first'] >= 0 and raw.count(part) == 1
        checks.append([hex(a), hex(b), found])
    assert checks[0][2] == {'base': -1, 'then': -1, 'first': 68}
    assert checks[1][2] == {'base': -1, 'then': 151, 'first': 157}
    print('Exact instruction runs, offsets (-1 absent)', checks)
    records['capture_runs'] = checks
    rows = []
    for n, case in enumerate(CASES):
        ref = oracle.case(n)
        assert machines['first'].case(n) == ref, n
        assert ref['reads'] == ([[16, 4], [0, 16]] * 2 if case[2] else [])
        rows.append(dict(case=case, target_and_object=ref))
    records['fixtures'] = rows
    native_results = native(CASES)
    for observed, row in zip(native_results['results'], rows, strict=True):
        reference = row['target_and_object']['output']
        assert observed == projection(reference), (row['case'], observed, projection(reference))
    records['native'] = native_results
    print('Native Rust fixtures agreed', len(rows), 'including',
          native_results['results'].count('panic'), 'panic classifications')
    control = {k: v.case(2) for k, v in machines.items()}
    assert control['then']['captures'] != control['first']['captures'] == control['base']['captures']
    assert control['base']['reads'] != control['first']['reads'] == control['then']['reads']
    assert control['base']['output'] == control['then']['output'] == control['first']['output']
    records['prior_controls'] = control
    for k, v in control.items():
        print(k, 'live capture reads', v['captures'], 'owner reads', v['reads'])
    print('Equal projections and external call traces', len(rows), 'target instructions visited',
          len(oracle.cpu.seen), 'source', len(machines['first'].cpu.seen))
    controls = []
    for which in range(2):
        for index in range(20):
            fault = (which, index)
            got = oracle.case(2, fault)
            assert machines['first'].case(2, fault) == got
            assert machines['base'].case(2, fault)['events'] != got['events']
            changed = bytearray(ADDRESS)
            changed[index] ^= 1
            events = {e[0]: e[1] for e in got['events'] if e[0] in ('cache', 'scan')}
            assert events['scan'] == (ADDRESS if which else changed).hex()
            assert events['cache'] == (changed if which else ADDRESS).hex()
            controls.append([which, index, events])
    records['copy_controls'] = controls
    print('Read version probes', len(controls), 'early scan, late cache. Base rejected.')
    records['mutation_checks'] = mutations(image, oracle, code, info, destinations)
    retain('records.json', records)
    retain('closure.bin', raw)
    candidate = dict(id='node115-info-api-position-filter-2c7fd80', component='info-api',
                     target='node115', label='Nonzero position row filter and source selection',
                     start=VA, end=END, target_body_sha256=sha(target),
                     comparison_mode='extent-mismatch', source_kind='first-party clean-room rebuild',
                     boundary_basis='Complete #115 .text FDE and rustc 1.95.0 call_mut STT_FUNC',
                     source=dict(path=ROOT+'/closure.bin', encoding='binary', length=len(raw),
                                 offset=0, body_sha256=sha(raw)), evidence=ROOT+'/records.json')
    retain('candidate.json', dict(schema_version=1, windows=[candidate]))
    print('PASS, one unregistered extent mismatch, zero aligned credit')


def mutations(image, oracle, code, info, destinations):
    # Flip individual bits in the independently compiled object. Both
    # pointer swaps would be invisible if both reads returned identical data.
    checks = []
    for off, expected, mask, n, fault, field in [
        (0x25f, 0xc0, 32, 2, (1, 19), 'events'),
        (0x39e, 0xe0, 32, 2, (0, 0), 'events'),
        (0x17, 0x10, 8, 2, None, 'output'),
        (0x6e4, 0x40, 8, 2, None, 'output'),
        (0x714, 0x78, 8, 3, None, 'output'),
    ]:
        edited = bytearray(code)
        assert edited[off] == expected
        edited[off] ^= mask
        variant = Runner(image, bytes(edited), dis(bytes(edited)))
        bad = variant.case(n, fault)[field]
        good = oracle.case(n, fault)[field]
        assert bad != good
        checks.append(dict(offset=hex(off), xor=mask, case=n, fault=fault,
                           field=field, correct=good, incorrect=bad))
    # Test relocation integrity apart from the code bytes. One incorrect
    # binding at a time must change only that decoded external destination.
    wrong = []
    for index, r in enumerate(info['relocations']):
        altered = destinations.copy()
        altered[index] += 1
        broken = place(bytes.fromhex(info['raw']), info['relocations'], VA, altered)
        observed = [d for _, _, d in refs(dis(broken))]
        assert observed != destinations and observed == altered
        wrong.append(r['offset'])
    print('Rejected', len(checks), 'independent code mutations and', len(wrong), 'wrong bindings')
    return dict(code=checks, shifted_relocations=wrong)


if __name__ == '__main__':
    main()
