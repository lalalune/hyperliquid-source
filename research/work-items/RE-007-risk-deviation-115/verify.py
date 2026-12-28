"""RE-007 #3916. Compare two complete #115 reference-oracle FDEs. MIT."""
import hashlib
import io
import json
import platform
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import compare
from fde_extents import eh_frame_records

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
BASE = '7f21f18d2f99514a8d8d5c84635931ecb883bada'
NODE = ROOT / 'artifacts/node/115/hl-node'
EVAL, TRACK = 0x366e7a0, 0x433d930
FLAGS = 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256'
COMMANDS = [
    FLAGS + ' --crate-type=rlib books.rs',
    FLAGS + ' --crate-type=rlib fixtures.rs --extern books=libbooks.rlib',
    FLAGS + ' --extern books=libbooks.rlib --extern fixtures=libfixtures.rlib -Csave-temps evaluate.rs',
]
# Operand offsets, compiler symbol role, GOT slot or None, target FDE start, extent.
CALLS = {
    EVAL: {
        94: ('config', 0x64e8cc0, 0x4209a50, 290),
        237: ('resolve', 0x64e6dc0, 0x3c43150, 420),
        370: ('discard', None, 0x36dae30, 842),
        653: ('search_tree', None, 0x35bf030, 338),
        690: ('binary_search_by', None, 0x4558710, 761),
        984: ('clear', None, 0x3ce7650, 747),
        1032: ('update', None, TRACK, 289),
    },
    TRACK: {
        50: ('entry', None, 0x3cc83c0, 994),
        58: ('ensure', None, 0x3f15c10, 416),
        112: ('elapsed', 0x64e0fc0, 0x162a290, 411),
    },
}
DATA = {
    EVAL: {
        269: (0x459608, struct.pack('<d', 3.0)),
        378: (0x459038, struct.pack('<d', .05)),
        446: (0x459608, struct.pack('<d', 3.0)),
        567: (0x4592b0, struct.pack('<d', 1.0)),
        888: (0x451210, struct.pack('<4I', 0x43300000, 0x45300000, 0, 0)),
        900: (0x450170, struct.pack('<dd', 2.**52, 2.**84)),
        953: (0x458dc8, struct.pack('<d', -1.0)),
    },
    TRACK: {
        165: (0x458d50, struct.pack('<d', 1e9)),
        185: (0x459010, struct.pack('<d', float('inf'))),
    },
}


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def reject(reason, fn, *args):
    try:
        fn(*args)
    except ValueError as exc:
        require(str(exc) == reason, f'unexpected rejection {exc}')
        return
    raise ValueError('accepted corruption ' + reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def flip(data, i):
    return data[:i] + bytes([data[i] ^ 1]) + data[i + 1:]


def decode(raw, va):
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    code = list(md.disasm(raw, va))
    require(sum(i.size for i in code) == len(raw), 'complete decode')
    return code


def display(code):
    for i in code:
        print(f'{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())


class Image:
    def __init__(self, data):
        require(sha(data) == SHA, 'digest')
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.text = self.elf.get_section_by_name('.text')
        self.fdes = {}
        for row in eh_frame_records(data)[1]:
            self.fdes.setdefault(row['start'], []).append(row)
        self.slots = {}
        for r in self.elf.get_section_by_name('.rela.dyn').iter_relocations():
            if r['r_info_type'] == 8 and r['r_info_sym'] == 0:
                require(r['r_offset'] not in self.slots, 'duplicate RELATIVE')
                self.slots[r['r_offset']] = r['r_addend']

    def read(self, va, n):
        pos, = self.elf.address_offsets(va, n)
        return self.data[pos:pos+n]

    def function(self, va, n):
        r, = self.fdes[va]
        require(self.text['sh_addr'] <= va < va+n <= self.text['sh_addr'] + self.text.data_size
                and r['end'] == va+n, 'function extent')
        raw = self.read(va, n)
        return raw, dict(r, file_offset=next(self.elf.address_offsets(va)), sha256=sha(raw))


def references(raw, va):
    sites = {}
    code = decode(raw, va)
    require(code[-1].mnemonic == 'ret', 'last return')
    starts = {i.address for i in code}
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in starts, 'jump')
        if i.mnemonic == 'call' and i.operands[0].type == cs.CS_OP_IMM:
            kind, field, dest = 4, i.imm_offset, i.operands[0].imm
        elif 'rip' in i.op_str:
            kind, field, dest = (9 if i.mnemonic == 'call' else 2), i.disp_offset, i.address+i.size+i.disp
        else:
            require(i.mnemonic != 'call', 'unknown call')
            continue
        require(field + 4 == i.size and i.address + i.size +
                struct.unpack_from('<i', i.bytes, field)[0] == dest, 'field geometry')
        sites[i.address + field - va] = (kind, dest)
    return sites


def bind(va, raw, slots):
    sites = references(raw, va)
    require(sites.keys() == CALLS[va].keys() | DATA[va].keys(), 'field offsets')
    for at, (_, slot, dest, _) in CALLS[va].items():
        require(sites[at] == ((9, slot) if slot else (4, dest)), 'call destination')
        if slot:
            require(slots.get(slot) == dest, 'GOT addend')
    for at, (addr, _) in DATA[va].items():
        require(sites[at] == (2, addr), 'literal destination')


def cleanup(trace, jump, table):
    ops = {i.address: (i.mnemonic + ' ' + i.op_str).strip() for i in trace + jump}
    for pc, op in [
        (0x366e86e, 'jae 0x366e8f7'), (0x366e8f7, 'mov word ptr [rsp + 0x90], 0x64'),
        (0x366e901, 'mov qword ptr [rsp + 0x98], rcx'), (0x366e909, 'lea rdi, [rsp + 0x90]'),
        (0x366e911, 'call 0x36dae30'), (0x36dae35, 'movzx eax, word ptr [rdi]'),
        (0x36dae38, 'cmp eax, 0xef'), (0x36dae3d, 'jg 0x36dae6b'),
        (0x36dae3f, 'add eax, -0x3d'), (0x36dae42, 'cmp eax, 0x9b'),
        (0x36dae47, 'ja 0x36dafea'), (0x36dae54, 'movsxd rax, dword ptr [rcx + rax*4]'),
        (0x36dae58, 'add rax, rcx'), (0x36dae5b, 'jmp rax'),
        (0x36dafea, 'pop rbx'), (0x36dafeb, 'pop r14'), (0x36dafed, 'pop r15'), (0x36dafef, 'ret'),
    ]:
        require(ops.get(pc) == op, f'cleanup {pc:x}: {ops.get(pc)}')
    ref, = (i for i in jump if i.address == 0x36dae4d)
    base = ref.address + ref.size + ref.disp
    require(base == 0x79b9c0 and ref.mnemonic == 'lea', 'jump table')
    addends = struct.unpack('<156i', table)
    require(base + addends[100 - 61] == 0x36dafea and
            base + addends[104 - 61] == 0x36daf09, 'cleanup dispatch')
    return dict(base=base, sha256=sha(table), index=39, offset=addends[39], destination=0x36dafea)


def supporting(im):
    raw, caller = im.function(0x38bb870, 1276)
    ins = decode(raw, caller['start'])
    ops = {i.address: i for i in ins}
    require(ops[0x38bbbae].mnemonic == 'call' and ops[0x38bbbae].operands[0].imm == EVAL
            and ops[0x38bbbb3].bytes == bytes.fromhex('3c02'), 'caller')
    display(i for i in ins if 0x38bbb61 <= i.address < 0x38bbbd0)
    raw, _ = im.function(EVAL, 1073)
    trace = decode(raw, EVAL)
    raw, _ = im.function(0x36dae30, 842)
    drop = decode(raw, 0x36dae30)
    table = im.read(0x79b9c0, 156 * 4)
    case = cleanup(trace, drop, table)
    display(i for i in drop if i.address <= 0x36dae5b or 0x36dafea <= i.address <= 0x36dafef)
    print('cleanup', case, table[4*39:4*40].hex())
    reject('cleanup dispatch', cleanup, trace, drop, flip(table, 4*39))
    raw, _ = im.function(0x3f15c10, 416)
    init = decode(raw, 0x3f15c10)
    by_address = {i.address: i for i in init}
    require(by_address[0x3f15c50].operands[1].imm == struct.unpack('<q', struct.pack('<d', 10.))[0]
            and by_address[0x3f15c5e].op_str == 'dword ptr [rsp + 8], 0'
            and by_address[0x3f15c66].op_str == 'dword ptr [rsp + 0x14], 0', 'default tracker')
    display(i for i in init if 0x3f15c44 <= i.address <= 0x3f15c6e)
    return dict(caller=caller, error=case)


def frame(raw, offset):
    size = 4 + struct.unpack_from('<I', raw, offset)[0]
    require(16 <= size <= 256 and offset + size <= len(raw), 'frame length')
    return raw[offset:offset+size]


def unwind(im, desc, obj, sym):
    section = obj.get_section_by_name('.eh_frame').data()
    tab = obj.get_section_by_name('.rela.eh_frame')
    syms = obj.get_section(tab['sh_link'])
    r, = (r for r in tab.iter_relocations()
          if syms.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
    require((r['r_info_type'], r['r_addend'], syms.get_symbol(r['r_info_sym'])['st_value'])
            == (2, 0, 0), 'frame relocation')
    off = r['r_offset'] - 8
    src = frame(section, off)
    cie = frame(section, off+4 - int.from_bytes(src[4:8], 'little'))
    va = desc['fde']
    dst = im.read(va, 4 + int.from_bytes(im.read(va, 4), 'little'))
    require(cie == im.read(desc['cie'], len(cie)) and src[8:12] == bytes(4), 'CIE')
    require(desc['lsda'] is None and not obj.get_section_by_name('.gcc_except_table.'+sym.name),
            'unexpected LSDA')
    require(not any(off <= op['r_offset'] < off + len(src) and op['r_offset'] != off+8
                    for op in tab.iter_relocations()), 'other FDE reference')
    placed = bytearray(src)
    struct.pack_into('<Ii', placed, 4, va+4-desc['cie'], desc['start']-(va+8))
    # Some rustc sections have four extra zero DW_CFA_nop bytes at the end.
    require(placed[12:] in (dst[12:], dst[12:]+bytes(4)), 'CFI program')
    require(placed[4:12] == dst[4:12], 'FDE linkage')
    return dict(cie=cie.hex(), source=src.hex(), target=dst.hex(), placed=placed.hex(),
                identical_after_placement=placed == dst, padding_difference=len(src)-len(dst))


def symbols(out):
    funcs = {}
    for path in sorted(out.glob('evaluate.evaluate*.rcgu.o')):
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        for sym in obj.get_section_by_name('.symtab').iter_symbols():
            if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                require(sym.name not in funcs, 'ambiguous symbol')
                funcs[sym.name] = obj, sym
    return funcs


def body(obj, sym):
    sec = obj.get_section(sym['st_shndx'])
    require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size
            and sec.name == '.text.'+sym.name, 'whole symbol')
    return sec.data()


def object_fields(obj, sym):
    tab = obj.get_section_by_name('.rela.text.' + sym.name)
    syms = obj.get_section(tab['sh_link'])
    fields = []
    values = []
    for r in tab.iter_relocations():
        dst = syms.get_symbol(r['r_info_sym'])
        name = dst.name or obj.get_section(dst['st_shndx']).name
        kind, pos = r['r_info_type'], r['r_offset']
        fields.append(dict(offset=pos, width=4, kind=kind, addend=r['r_addend'], symbol=name))
        if kind == 2:
            sec = obj.get_section(dst['st_shndx'])
            require(sec.name.startswith('.rodata.cst') and sec['sh_entsize'] in (8, 16), 'constant pool')
            at = dst['st_value']
            values.append(sec.data()[at:at+sec['sh_entsize']])
        else:
            require(dst['st_value'] == 0, 'callee offset')
    return fields, values


def place(va, src, rows, values):
    require([row['offset'] for row in rows] == sorted(CALLS[va].keys() | DATA[va].keys()), 'offsets')
    require(values == [raw for _, raw in DATA[va].values()], 'compiler constants')
    patched = bytearray(src)
    for row in rows:
        pos = row['offset']
        if pos in CALLS[va]:
            role, slot, dest, _ = CALLS[va][pos]
            require(role in row['symbol'], 'callee role')
            if slot:
                dest = slot
            kind = 9 if slot else 4
        else:
            kind, dest = 2, DATA[va][pos][0]
            require(row['symbol'].startswith('.LCPI'), 'literal role')
        require((row['width'], row['addend'], row['kind']) == (4, -4, kind)
                and src[pos:pos+4] == bytes(4), 'RELA')
        struct.pack_into('<i', patched, pos, dest-(va+pos+4))
    return bytes(patched)


def predict(src, rows, values, evaluator, sibling):
    """Use only the two caller-side regions. The tracker and its FDE are unavailable."""
    call = references(evaluator, EVAL)[0x408]   # direct call at 0x366eba7
    require(call[0] == 4, 'tracker call')
    start = call[1]
    refs = references(sibling, 0x366f900)
    # The 740-byte duration path has the same consecutive entry, default and
    # elapsed calls, then signed-fraction conversion and the infinity test.
    named = {'entry': refs[0x211], 'ensure': refs[0x219], 'elapsed': refs[0x249]}
    literal = {struct.pack('<d',1e9):refs[0x281], struct.pack('<d',float('inf')):refs[0x295]}
    require(references(src,0) == {r['offset']:(r['kind'],r['offset']+4) for r in rows},
            'candidate RELA fields')
    data = iter(values)
    result = bytearray(src)
    resolved = []
    for r in rows:
        p = r['offset']
        require(r['width'] == 4 and r['addend'] == -4 and src[p:p+4] == bytes(4), 'candidate field')
        if r['kind'] == 2:
            require(r['symbol'].startswith('.LCPI'), 'candidate literal')
            operand = next(data)
            require(operand in literal, 'candidate value')
            kind, dest = literal.pop(operand)
        else:
            role, = (k for k in named if k in r['symbol'])
            kind, dest = named.pop(role)
        require(r['kind'] == kind, 'candidate role')
        displacement = dest + r['addend'] - (start + p)
        struct.pack_into('<i',result,p,displacement)
        resolved.append([p,kind,dest,displacement])
    require(not named and not literal and next(data,None) is None, 'all references resolved')
    return bytes(result),dict(start=start, operands=resolved)


def sibling_placement(im, obj, sym):
    oracle, _ = im.function(EVAL,1073)
    sibling, info = im.function(0x366f900,740)
    args = (body(obj,sym), *object_fields(obj,sym))
    placed, layout = predict(*args,oracle,sibling)
    require(layout['start'] == TRACK, 'tracker start')
    print('sibling FDE', info)
    display(i for i in decode(sibling,0x366f900) if 0x366fb10 <= i.address <= 0x366fb99)
    print('placement using caller and sibling alone',layout,sha(placed))
    for at in (0x211,0x219,0x249,0x281,0x295):
        changed, _ = predict(*args,oracle,flip(sibling,at))
        reject('placed body',identical,placed,changed)
    changed, _ = predict(*args,flip(oracle,0x408),sibling)
    reject('placed body',identical,placed,changed)
    return placed,dict(sibling=info,sha256=sha(placed),**layout)


def check_linked(out, funcs):
    """Check the Linux-linked, executed test body and its actual call targets."""
    blob = (out/'evaluate').read_bytes()
    exe = ELFFile(io.BytesIO(blob))
    symbols = {s.name:s for s in exe.get_section_by_name('.symtab').iter_symbols() if s['st_size']}
    slots = {r['r_offset']:r['r_addend'] for r in exe.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and r['r_info_sym'] == 0}

    def at(offset, n):
        pos, = exe.address_offsets(offset, n)
        return blob[pos:pos+n]

    for name in ('evaluate','update'):
        sym = symbols[name]
        source = body(*funcs[name])
        rows, values = object_fields(*funcs[name])
        values = iter(values)
        addr = sym['st_value']
        linked = at(addr,sym['st_size'])
        require(compare(source,linked,rows)['relocation_qualified'], 'linked outside fields')
        sites = references(linked,addr)
        for r in rows:
            kind, dest = sites[r['offset']]
            require(r['kind'] == kind, 'linked operand')
            if kind == 2:
                value = next(values)
                require(at(dest,len(value)) == value, 'linked literal')
            else:
                callee = r['symbol'].removeprefix('.text.')
                require((dest if kind == 4 else slots[dest]) == symbols[callee]['st_value'],
                        'linked callee')
        require(len(sites) == len(rows) and next(values,None) is None, 'linked references')
    print('executed both rebuilt symbols, verified test linkage outside RELA and all local referents')


def identical(a, b):
    require(a == b, 'placed body')


def checked(im, va, obj, sym, out_offset, funcs):
    src = body(obj, sym)
    node, desc = im.function(va, {EVAL:1073, TRACK:289}[va])
    bind(va, node, im.slots)
    rows, values = object_fields(obj, sym)
    fields = references(src, va)
    require(fields == {r['offset']: (r['kind'], va + r['offset'] + 4) for r in rows}, 'object fields')
    places = place(va, src, rows, values)
    identical(places, node)
    metrics = compare(src, node, rows)
    require(metrics['non_relocation_difference_offsets'] == [], 'not qualified')
    frame_data = unwind(im, desc, obj, sym)
    print('window', sym.name, hex(va), desc, sha(src))
    print('object', src.hex())
    print('target')
    display(decode(node, va))
    print('fields', rows)
    print('unwind', frame_data)
    print('metrics', metrics)
    callees = []
    for at, (role, slot, addr, size) in CALLS[va].items():
        target, rec = im.function(addr, size)
        print('callee', role, at, hex(slot or 0), hex(addr), rec)
        if role in ('search_tree', 'binary_search_by'):
            name, = (r['symbol'] for r in rows if r['offset'] == at)
            lib, fn = funcs[name]
            require(body(lib, fn) == target and not lib.get_section_by_name('.rela.text.'+name),
                    'search match')
            rec['unwind'] = unwind(im, rec, lib, fn)
            rec['raw_equal'] = size
        callees.append(dict(role=role, slot=slot, offset=at, **rec))
        reject('call destination', bind, va, flip(node, at), im.slots)
        if slot:
            reject('GOT addend', bind, va, node, {**im.slots, slot:addr+1})
    for i, (at, (addr, data)) in enumerate(DATA[va].items()):
        require(im.read(addr, len(data)) == data == values[i], 'literal pool')
        print('literal', at, hex(addr), data.hex())
        reject('literal destination', bind, va, flip(node, at), im.slots)
        bad = values.copy()
        bad[i] = flip(values[i], 0)
        reject('compiler constants', place, va, src, rows, bad)
    for i, r in enumerate(rows):
        for k, v, msg in [('kind', 1, 'RELA'), ('addend', 0, 'RELA'), ('offset', r['offset']+1, 'offsets')]:
            bad = rows.copy()
            bad[i] = {**r, k: v}
            reject(msg, place, va, src, bad, values)
        if r['offset'] in CALLS[va]:
            bad = rows.copy()
            bad[i] = {**r, 'symbol': 'unrelated'}
            reject('callee role', place, va, src, bad, values)
    for i in range(len(node)):
        reject('placed body', identical, places, flip(node, i))
    reject('placed body', identical, places, node[:-1])
    reject('placed body', identical, places, node + bytes(1))
    print('rejected all target byte mutations, truncation, extension, reference and metadata controls')
    return src, dict(start=va, end=desc['end'], target_body_sha256=sha(node), source_body_sha256=sha(src),
                     source_offset=out_offset, symbol=sym.name, relocations=rows, **metrics,
                     placed_sha256=sha(places), target=desc, frames=frame_data, calls=callees,
                     constants=[dict(offset=p, address=a, data=d.hex()) for p,(a,d) in DATA[va].items()])


def unmatched(im, obj, sym, funcs):
    """Keep whole independent extents. Do not assign shared masks."""
    node, desc = im.function(EVAL, 1073)
    bind(EVAL, node, im.slots)
    target = references(node, EVAL)
    src = body(obj, sym)
    require(len(src) != len(node), 'review changed extent')
    rows, values = object_fields(obj, sym)
    require(values == [raw for _, raw in DATA[EVAL].values()], 'compiler constants')
    require(references(src,EVAL) == {r['offset']: (r['kind'], EVAL+r['offset']+4)
                                     for r in rows}, 'object fields')
    links, helpers = [], {}
    for at,row in zip(sorted(target), rows, strict=True):
        pos = row['offset']
        require(row['kind'] == target[at][0] and row['addend'] == -4 and src[pos:pos+4] == bytes(4),
                'different field order')
        if at in CALLS[EVAL]:
            name, slot, va, n = CALLS[EVAL][at]
            require(name in row['symbol'], 'different call order')
            code, fn = im.function(va,n)
            if name in ('search_tree','binary_search_by'):
                lib, entry = funcs[row['symbol']]
                require(body(lib,entry) == code and not lib.get_section_by_name('.rela.text.'+entry.name),
                        'search match')
                fn['unwind'] = unwind(im,fn,lib,entry)
                fn['raw_equal'] = n
            helpers[name] = fn
            links.append(dict(role=name, slot=slot, destination=va, target_position=at, source_position=pos))
            reject('call destination', bind, EVAL, flip(node, at), im.slots)
            if slot:
                reject('GOT addend', bind, EVAL, node, {**im.slots, slot:va+1})
        else:
            addr,data = DATA[EVAL][at]
            require(im.read(addr,len(data)) == data and row['symbol'].startswith('.LCPI'), 'literal')
            links.append(dict(destination=addr, target_position=at, source_position=pos, value=data.hex()))
            reject('literal destination', bind, EVAL, flip(node, at), im.slots)
    frame_tab = obj.get_section_by_name('.rela.eh_frame')
    symtab = obj.get_section(frame_tab['sh_link'])
    rel, = (r for r in frame_tab.iter_relocations()
            if symtab.get_symbol(r['r_info_sym'])['st_shndx'] == sym['st_shndx'])
    off = rel['r_offset']-8
    src_fde = frame(obj.get_section_by_name('.eh_frame').data(),off)
    dst_fde = im.read(desc['fde'],4+int.from_bytes(im.read(desc['fde'],4),'little'))
    require(struct.unpack_from('<I',src_fde,12)[0] == len(src) and src_fde[12:] != dst_fde[12:],
            'source CFI extent')
    print('extent mismatch', sym.name, hex(EVAL), desc, len(src), sha(src))
    print('target')
    display(decode(node, EVAL))
    print('object', src.hex())
    display(decode(src, 0))
    print('calls and constants', links)
    print('helpers', helpers)
    print('unwind', src_fde.hex(), dst_fde.hex())
    return src, dict(start=EVAL, end=desc['end'], status='extent-mismatch',
                     source_length=len(src), source_body_sha256=sha(src), target=desc,
                     source_relocations=rows, references=links, helpers=helpers,
                     source_fde=src_fde.hex(), target_fde=dst_fde.hex())


EXPECTED = ('tracker cases 576 code counts [468, 54, 54]\n'
            'evaluation cases 768 disabled clear alert other [192, 288, 64, 224]\n')
MUTATIONS = [
    ('tracker.rs', '125 | 135', '126 | 135'),
    ('tracker.rs', 'duration > limit', 'duration >= limit'),
    ('tracker.rs', 'n <= 10_000_000_000_000', 'n < 10_000_000_000_000'),
    ('evaluate.rs', 'diff < threshold', 'diff <= threshold'),
    ('evaluate.rs', 'tag: 100', 'tag: 104'),
    ('evaluate.rs', '0.05', '0.01'),
]


def build(out, mutation=None):
    for name in ('books.rs','tracker.rs','evaluate.rs','fixtures.rs'):
        shutil.copyfile(HERE/name,out/name)
    if mutation:
        filename,old,new = mutation
        path = out/filename
        src = path.read_text(encoding="utf-8")
        require(old in src, 'unchanged control')
        path.write_text(src.replace(old,new), encoding="utf-8")
    for cmd in COMMANDS if not mutation else COMMANDS[-1:]:
        subprocess.run(cmd.split(),cwd=out,check=True)
    # The reconstructed executable has no import of the captured node.
    run = subprocess.run(['./evaluate'],cwd=out,capture_output=True,text=True)
    if mutation:
        require(run.returncode != 0 and 'assertion' in run.stderr, 'fixture accepted control')
    else:
        require(run.returncode == 0 and run.stdout == EXPECTED, 'offline fixtures')
    funcs = symbols(out)
    if not mutation:
        check_linked(out, funcs)
    if mutation:
        name = 'update' if filename == 'tracker.rs' else 'evaluate'
        raw = body(*funcs[name])
        print('rejected', mutation, len(raw), sha(raw))
    return funcs


def main():
    source = {n:sha((HERE/n).read_bytes()) for n in ('books.rs','tracker.rs','evaluate.rs','fixtures.rs')}
    print('RE-007-risk-deviation-115 #3916', SHA, BASE)
    print('python3 -B research/work-items/RE-007-risk-deviation-115/verify.py')
    print(platform.system(),platform.machine(),platform.python_version(),cs.__version__,elftools.__version__)
    print(subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip())
    print(*COMMANDS,'./evaluate',sep='\n')
    print('inputs',source)
    im = Image(NODE.read_bytes())
    extra = supporting(im)
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as td:
        out = Path(td)
        one,two = out/'one',out/'two'
        one.mkdir()
        two.mkdir()
        funcs = build(one)
        second = build(two)
        print(EXPECTED,end='')
        def capture(fs):
            placed,blind = sibling_placement(im,*fs['update'])
            updater,r0 = checked(im,TRACK,*fs['update'],0,fs)
            identical(placed,im.function(TRACK,len(placed))[0])
            require(r0['frames']['identical_after_placement'], 'tracker FDE placement')
            evaluator,r1 = unmatched(im,*fs['evaluate'],fs)
            rec = dict(target_sha256=SHA, reference=BASE, sources=source, commands=COMMANDS,
                       fixtures=EXPECTED, evidence=extra, placement=blind, records=[r0], evaluator=r1)
            return {'placed.bin':placed, 'update.bin':updater, 'evaluate.bin':evaluator,
                    'records.json':(json.dumps(rec, indent=2)+'\n').encode()}
        artifacts = capture(funcs)
        import contextlib
        with contextlib.redirect_stdout(io.StringIO()):
            require(artifacts == capture(second), 'clean rebuild')
        print('two clean builds agree')
        for mutation in MUTATIONS:
            build(two,mutation)
    for name,blob in artifacts.items():
        if '--write' in sys.argv:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name,sha(blob))


if __name__ == '__main__':
    main()
