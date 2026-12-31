"""RE-010 / #3924. Offline guard comparison from the repository root."""
import argparse
import hashlib
import io
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import tempfile

import capstone as cs
from capstone.x86_const import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile
from paths import START, END, HANDLERS, differential, x

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / 'work/i3924-step2-b'
BASE = '08e782023b18634e8586235b0457bd5b641c9e5c'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
JUMP = 0x7c7608
KINDS = {2:'PC32', 4:'PLT32', 9:'GOTPCREL'}
# Ordered symbolic bindings, independent of operand position in the object.
PLAN = [
    ('memcmp', 9, 0x64dfb50), ('8position', 4, 0x4551fd0),
    ('.LCPI', 2, 0x459ac0), ('duration_from_seconds', 9, 0x64e0f70),
    ('overflowing_add_signed', 9, 0x64e0f78), ('8add_days', 9, 0x64e0aa0),
    ('anon.', 2, 0x4679d0), ('anon.', 2, 0x4679d0), ('anon.', 2, 0x4679d0),
    ('8identity', 4, 0x3ef3bd0), ('8identity', 4, 0x3ef3bd0),
    ('.rodata.check', 2, JUMP), ('.Lswitch.table.check', 2, 0x7c9820),
    ('__udivti3', 9, 0x64dfaf8), ('__udivti3', 9, 0x64dfaf8),
]
ADDENDS = [-4]*6 + [0, 4, -4] + [-4]*6


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(image, va, size):
    offset = image.offset(va)
    assert image.offset(va+size-1) == offset+size-1
    return image.blob[offset:offset+size]


def decode(body, start):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    ins = {i.address:i for i in md.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == len(body)
    for i in ins.values():
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            assert i.operands[0].imm in ins
    return ins


def fields(ins, start):
    refs = []
    for i in ins.values():
        for arg in i.operands:
            if arg.type == X86_OP_MEM and arg.mem.base == X86_REG_RIP:
                assert i.disp_size == 4 and i.disp_offset+4 == i.size
                refs.append((i.address-start+i.disp_offset, i.address+i.size+arg.mem.disp))
            if i.mnemonic == 'call' and arg.type == X86_OP_IMM:
                assert i.imm_size == 4
                refs.append((i.address-start+i.imm_offset, arg.imm))
    return refs


def fde(image, va, start, length):
    size, back, rel, n = struct.unpack('<IIiI', read(image, va, 16))
    assert va+8+rel == start and n == length
    assert image.exact_fde(start) == (start, start+n)
    assert image.offset(start) == start-4096
    return dict(va=hex(va), cie=hex(va+4-back), start=hex(start),
                length=n, raw=read(image, va, size+4).hex())


def trace(image):
    result = []
    for h, f, wrapper, length in zip(HANDLERS, [0x116b584, 0x13136f4, 0x1313640],
                                    [0x2c1c240, 0x554fa40, 0x54fa100], [1087, 1898, 1898]):
        assert image.exact_fde(wrapper) == (wrapper, wrapper+length)
        body = read(image, h, 3617)
        ins = decode(body, h)
        outer = decode(read(image, wrapper, length), wrapper)
        calls = [i for i in outer.values() if i.mnemonic == 'call'
                 and i.operands[0].type == X86_OP_IMM and i.operands[0].imm == h]
        assert len(calls) == 1
        calls_only = {a:i for a, i in ins.items() if i.mnemonic == "call"}
        assert (0xbdd, START) in fields(calls_only, h)
        assert (0xcc0, 0x64e7000) in fields(calls_only, h)
        assert (0xc09, 0x64df508) in fields(calls_only, h)
        assert ins[h+0xbe9].operands[0].imm == h+0xce1
        assert ins[h+0xda0].operands[0].imm == h+0x5df
        result.append(dict(fde=fde(image, f, h, len(body)), wrapper=hex(wrapper),
                           wrapper_call=hex(calls[0].address), call_bytes=calls[0].bytes.hex(),
                           guard_call=hex(h+0xbdc), submit_call=hex(h+0xcbe),
                           spans={hex(h+a):body[a:b].hex() for a, b in
                                  [(0x45f, 0x477), (0xb33, 0xcc4), (0xce1, 0xda5)]}))
    return result


def slots(image):
    expected = {0x64e0f70:0x15ed960, 0x64e0f78:0x162a9a0, 0x64e0aa0:0x16290d0,
                0x64dfaf8:0x63efec0, 0x64e7000:0x434daa0,
                0x64dfb50:'memcmp', 0x64df508:'memcpy'}
    with x.BINARY.open('rb') as f:
        symbols = ELFFile(f).get_section_by_name('.dynsym')
        got = {}
        for slot, kind, addend, sym in image.relocations():
            if slot not in expected:
                continue
            assert slot not in got
            if kind == 6:
                assert addend == 0
                got[slot] = symbols.get_symbol(sym).name
            else:
                assert kind == 8 and not sym
                got[slot] = addend
    assert got == expected
    return {hex(k):hex(v) if type(v) is int else v for k, v in got.items()}


def relocations(obj, section):
    sec = obj.get_section_by_name('.rela'+section)
    assert obj.get_section(sec['sh_info']).name == section
    symbols = obj.get_section(sec['sh_link'])
    for r in sec.iter_relocations():
        sym = symbols.get_symbol(r['r_info_sym'])
        assert sym['st_value'] == 0
        name = sym.name or obj.get_section(sym['st_shndx']).name
        yield r['r_offset'], r['r_info_type'], name, r['r_addend']


def one(directory, pattern):
    path, = directory.glob(pattern)
    return path.read_bytes()


def place(obj, section, base, plan, addends, target_refs):
    raw = obj.get_section_by_name(section).data()
    placed = bytearray(raw)
    records = []
    for (off, kind, name, a), (marker, k, s), expected, (site, referent) in zip(
            relocations(obj, section), plan, addends, target_refs, strict=True):
        assert k == kind and marker in name and a == expected
        assert s+a+4 == referent and raw[off:off+4] == bytes(4)
        field = struct.pack('<i', s+a-(base+off))
        placed[off:off+4] = field
        records.append(dict(offset=off, kind=KINDS[k], symbol=name, addend=a,
                            symbol_va=hex(s), destination=hex(referent),
                            target_offset=site, displacement=field.hex()))
    ins = decode(placed, base)
    assert fields(ins, base) == [(r['offset'], int(r['destination'], 16)) for r in records]
    return raw, bytes(placed), ins, records


def project(image, directory, target_ins):
    obj_data = one(directory, 'pending.pending.*.rcgu.o')
    obj = ELFFile(io.BytesIO(obj_data))
    assert obj['e_machine'] == 'EM_X86_64' and obj['e_type'] == 'ET_REL'
    symbols = obj.get_section_by_name('.symtab')
    func, = symbols.get_symbol_by_name('check')
    assert func['st_info']['type'] == 'STT_FUNC' and func['st_value'] == 0
    assert obj.get_section(func['st_shndx']).name == '.text.check'
    raw, body, ins, rels = place(obj, '.text.check', START, PLAN, ADDENDS, fields(target_ins, START))
    assert func['st_size'] == len(raw)
    target = read(image, START, END-START)
    assert len(raw) != len(target)
    foff, = [off-8 for off, k, name, a in relocations(obj, '.eh_frame')
             if name == '.text.check' and k == 2 and a == 0]
    frames = obj.get_section_by_name('.eh_frame').data()
    size, back, _, extent = struct.unpack_from('<IIII', frames, foff)
    assert extent == len(body) and foff+4-back == 0
    frame = frames[foff:foff+size+4]
    sname = rels[1]['symbol']
    search = read(image, 0x4551fd0, 509)
    sraw, sbody, _, search_rels = place(obj, sname, 0x4551fd0, [PLAN[0]]*5, [-4]*5,
                                   fields(decode(search, 0x4551fd0), 0x4551fd0))
    assert sbody == search
    ident = obj.get_section_by_name(rels[9]['symbol']).data()
    assert rels[9]['symbol'] == rels[10]['symbol']
    # Verify literal data in the exact support CGU containing the imported MAX.
    support = ELFFile(io.BytesIO(one(directory, 'pending.support-*.rcgu.o.rcgu.o')))
    time, = support.get_section_by_name('.symtab').get_symbol_by_name(rels[6]['symbol'])
    assert time['st_size'] == 12 and time['st_value'] == 0
    maximum = support.get_section(time['st_shndx']).data()
    assert maximum == read(image, 0x4679d0, 12)
    day = obj.get_section_by_name('.rodata.cst8').data()
    assert day == read(image, 0x459ac0, 8) == struct.pack('<d', 86400.)
    nonce = obj.get_section_by_name(rels[12]['symbol']).data()
    assert nonce == read(image, 0x7c9820, 40) == struct.pack('<5Q', 128, 120, 136, 152, 136)
    raw_table = obj.get_section_by_name('.rodata.check').data()
    assert raw_table == bytes(20)
    table = bytearray(raw_table)
    cells = []
    for i, (off, kind, name, a) in enumerate(relocations(obj, '.rodata.check')):
        assert off == 4*i and kind == 2 and name == '.text.check'
        jump = START+a-off
        actual = JUMP+struct.unpack('<i', read(image, JUMP+off, 4))[0]
        assert jump in ins and actual in target_ins
        struct.pack_into('<i', table, off, jump-JUMP)
        cells.append(dict(offset=off, addend=a, source=hex(jump), target=hex(actual)))
    assert len(cells) == 5
    literals = {}
    for va, b, width in [(JUMP, table, 4), (0x4679d0, maximum, 4), (0x459ac0, day, 8), (0x7c9820, nonce, 8)]:
        for off in range(0, len(b), width):
            literals[va+off] = int.from_bytes(b[off:off+width], 'little')
    record = dict(object_sha256=sha(obj_data), length=len(raw), source_sha256=sha(raw),
                  raw=raw.hex(), placed=body.hex(), placed_sha256=sha(body),
                  raw_equal=raw == target, placed_equal=body == target,
                  instruction_count=len(ins), relocations=rels, object_fde=frame.hex(),
                  instructions_at_different_table_destinations=sum(c['source'] != c['target'] for c in cells),
                  jump_cells=cells, raw_table=raw_table.hex(), placed_table=table.hex(),
                  nonce=nonce.hex(), day=day.hex(), maximum=maximum.hex(),
                  position=dict(raw=sraw.hex(), relocations=search_rels, placed_equal=True),
                  cached_only_accessor=dict(raw=ident.hex(), target_length=235))
    return record, (body, literals), ins


def disassembly(target, compiler, visited):
    rows = ['body\tva\tencoding\tinstruction\ttarget_visited']
    for label, ins in [('node115', target), ('placed', compiler)]:
        for a, i in ins.items():
            hit = int(a in visited) if label == 'node115' else '-'
            rows.append(f'{label}\t{a:#x}\t{i.bytes.hex()}\t{i.mnemonic} {i.op_str}\t{hit}')
    return '\n'.join(rows)+'\n'


def corruption(record, projection, target_ins):
    # Check each linked operand against its own expected destination, even
    # when the corresponding #115 instruction is at a different offset.
    body, _ = projection
    def check(b):
        assert len(b) == record['length']
        assert fields(decode(b, START), START) == [
            (r['offset'], int(r['destination'], 16)) for r in record['relocations']]
    check(body)
    rejected = []
    for r in record['relocations']:
        off = r['offset']
        changed = bytearray(body)
        changed[off] ^= 1
        try:
            check(changed)
        except AssertionError:
            rejected.append(off)
    assert len(rejected) == 15
    for short in [body[:-1], body[1:], body+b'\0']:
        try:
            check(short)
        except AssertionError:
            continue
        raise AssertionError('extent check failed')
    # Distinct direct edges in the candidate must still point at starts.
    assert all(int(cell['target'], 16) in target_ins for cell in record['jump_cells'])
    return rejected


def generate(out):
    print('RE-010 #3924 node115', SHA)
    image = x.load_image(expected=SHA)
    target = read(image, START, END-START)
    ti = decode(target, START)
    callers = trace(image)
    bindings = slots(image)
    guard = fde(image, 0xe8a288, START, len(target))
    for c in callers:
        print(c['wrapper_call'], '->', c['fde']['start'], 'guard call', c['guard_call'])
    a, overlay, si = project(image, out/'a', ti)
    b, _, _ = project(image, out/'b', ti)
    control, _, _ = project(image, out/'eager', ti)
    assert a == b
    assert (control['length'], len(target), a['length']) == (1291, 1329, 1330)
    print('Two identical pending objects', a['object_sha256'])
    print('Eager fee control', control['length'], 'target', len(target), 'deferred', a['length'])
    print('Guard raw equal', a['raw_equal'], 'placed equal', a['placed_equal'], 'extent mismatch')
    print('Text fixups', len(a['relocations']), 'table fixups', len(a['jump_cells']))
    rejected = corruption(a, overlay, ti)
    print('Rejected', len(rejected), 'changed operands and three wrong extents')
    lines, controls, seen = differential(image, out/'driver', overlay)
    assert len(seen) == 312 and len(ti) == 318
    print('Unvisited guard instructions', [(hex(pc), i.mnemonic) for pc, i in ti.items() if pc not in seen])
    probe = 'research/work-items/RE-001-i3917-bridge-retain-predicates/probe/'
    deps = ['src/node115-base/src/l1_map.rs',
            'tools/x86_115.py', 'tools/fde_extents.py', 'tools/elf_index.py']
    deps += [probe+f for f in ('Cargo.toml', 'Cargo.lock', 'base/Cargo.toml', 'base/src/lib.rs',
                              'support/Cargo.toml', 'support/src/lib.rs')]
    inputs = {path:sha(Path(path).read_bytes()) for path in deps}
    records = dict(target_sha256=SHA, base=BASE, input_sha256=inputs,
                   fde=guard, target=target.hex(), target_sha256_body=sha(target),
                   target_switch=read(image, JUMP, 20).hex(), callers=callers,
                   dynamic_slots=bindings, eager=control, deferred=a,
                   rejected_source_fields=rejected, decoder_mutations=controls,
                   target_guard_instructions=len(ti), target_guard_visited=len(seen))
    path = P.relative_to(ROOT).as_posix()
    row = dict(id='node115-i3924-pending-guard-4210fa0',
               label='evm_raw_tx pending transaction expiry, duplicate and replacement guard (0x4210fa0, extent mismatch)',
               component='action-dispatch', target='node115', start=START, end=END,
               comparison_mode='extent-mismatch', target_body_sha256=sha(target),
               source_kind='first-party clean-room rebuild',
               boundary_basis='Full #115 FDE and full rustc 1.95.0 ThinLTO STT_FUNC check, unequal extents, three action-8 callers',
               source=dict(path=path+'/guard.hex', encoding='hex', offset=0,
                           length=a['length'], body_sha256=a['source_sha256']),
               evidence=path+'/records.json')
    fmt = lambda r: json.dumps(r, indent=2, sort_keys=True)+'\n'
    return {'records.json':fmt(records), 'guard.hex':a['raw']+'\n',
            'candidate.json':fmt(dict(schema_version=1, windows=[row])),
            'paths.tsv':lines, 'instructions.tsv':disassembly(ti, si, seen)}


def portable(content):
    """Compare the entire report except directory-dependent compiler metadata."""
    record = json.loads(content)
    labels = {}
    for kind in ('deferred', 'eager'):
        row = record[kind]
        assert re.fullmatch('[0-9a-f]{64}', row.pop('object_sha256'))
        for field in row['relocations']:
            name = field['symbol']
            if name.startswith('_ZN6chrono'):
                stable = re.sub(r'17h[a-f0-9]{16}E$', '17h<hash>E', name)
            elif re.fullmatch(r'anon\.[0-9a-f]{32}\.0\.llvm\.[0-9]+', name):
                stable = 'anon.<hash>.0.llvm.<id>'
            else:
                continue
            assert labels.setdefault(stable, name) == name
            field['symbol'] = stable
    assert len(labels) == 3
    return record


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--record', action='store_true', help='write fresh results in this packet')
    args = parser.parse_args()
    os.chdir(ROOT)
    if not __debug__:
        raise SystemExit('Python assertions are required')
    W.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=W) as tmp:
        subprocess.run(['bash', str(P/'build.sh'), tmp], check=True)
        generated = generate(Path(tmp))
    for name, content in generated.items():
        dest = P/name
        if args.record:
            dest.write_text(content)
        if name == 'records.json':
            (W/name).write_text(content)
            assert portable(dest.read_text()) == portable(content), name
        else:
            assert dest.read_text() == content, name
        print(name, sha(content.encode()))
    print('PASS. One unequal-extent candidate. Zero identity credit.')


if __name__ == '__main__':
    main()
