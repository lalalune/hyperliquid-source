#!/usr/bin/env python3
"""RE-006 #3915 paired #115 spot removal, adapted from the MIT levelperp probe."""
import argparse
import io
import os
import json
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
from collections import Counter
from dataclasses import asdict
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT/'tools'))
import x86_115 as x
from grow_family_panic_static import _decode_lsda
from replay import Replay, Case, cases, check, digest

SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
TWIN=(0x58e1f40,0x58e1400)  # short, extended World
DIRECT={
 'orphan':0x58e5b60,'detach':0x58e6f10,'unparent':0x58e5510,
 'entry':0x4dc18a0,'state_wait':0x4da7880,'take':0x4dde1c0,
 'remove_oid':0x4e37a10,
 'waiting':0x58eeb20,
 'search':0x57f3ce0,'maintain':0x518e690,'unlink':0x58dfbc0,
 'prune':0x4dded40,'drop_level':0x5946f70,'resting':0x58eb380,
 'clone':0x5b45a00,'state_slot':0x4da48b0,'remove_index':0x51d5010,
 'drop_event':0x5948db0,'drop_row':0x5953470,'drop_terms':0x5957f70,
 'resume':0x63f0a50}
GOT={'tracker':0x64e5a40,'memcpy':0x64df508,'alloc_error':0x64df498,
     'malloc':0x64df480,'grow':0x64e4f88,'release':0x64e5a50,
     'free':0x64df4a0,'unwrap':0x64df6a0,'abort':0x64df4c0}
CS=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
CS.detail=True
def direct(twin):return dict(DIRECT,counter=(0x5913430,0x5913b20)[twin])
def roles(twin):return {v:k for k,v in (direct(twin)|GOT).items()}

DYNAMIC = {'malloc': 0x6355830, 'alloc_error': 0x141e264, 'free': 0x635de30, 'abort': 0x1680cab,
           'unwrap': 0x1680c30, 'grow': 0x5962310, 'tracker': 0x434dca0, 'release': 0x3c0daf0}
LOCS = {0x64a3508: ('l1/src/book/level.rs', 32, 54)}
LEAS = (0x91f9eb,0x64a35e0,0x64a3508)
MSG = b"called \x60Result::unwrap()\x60 on an \x60Err\x60 value"
ORDER = """orphan detach unparent entry state_wait take remove_oid tracker memcpy waiting
alloc_error malloc memcpy memcpy grow memcpy tracker counter memcpy memcpy search maintain unlink
memcpy prune drop_level resting memcpy clone memcpy grow memcpy entry state_slot remove_index
counter memcpy memcpy release free free unwrap drop_event abort drop_row drop_event abort
drop_row drop_terms resume abort""".split()


def u32(buf, off):
    return struct.unpack_from('<I', buf, off)[0]


def read(im, addr, size):
    off = im.offset(addr)
    check(im.offset(addr+size-1) == off+size-1, 'noncontiguous VA')
    return im.blob[off:off+size]


def target_links(im):
    parsed = ELFFile(io.BytesIO(im.blob))
    symbols = parsed.get_section_by_name('.dynsym')
    rel = im.relative()
    check(all(rel[GOT[name]] == addr for name, addr in DYNAMIC.items()), 'GOT')
    check([(typ, add, symbols.get_symbol(sym).name) for off, typ, add, sym in im.relocations()
           if off == GOT['memcpy']] == [(6, 0, 'memcpy')], 'memcpy')
    addr = DIRECT['resume']
    ins = next(CS.disasm(read(im, addr, 16), addr))
    check(ins.bytes[:2] == b'\xff\x25' and addr + ins.size + ins.disp == 0x64ee178, 'resume PLT')
    r, = [r for r in parsed.get_section_by_name('.rela.plt').iter_relocations() if r['r_offset'] == 0x64ee178]
    check(r['r_info_type'] == 7 and symbols.get_symbol(r['r_info_sym']).name == '_Unwind_Resume', 'resume')
    locs = {a: im.location(a, rel) for a in LOCS}
    check(locs == LOCS, 'locations')
    check(read(im, LEAS[0], 43) == MSG, 'panic strings')
    tables = {}
    for slot, size, align, drop, fmt in [
        (0x64a35e0, 0, 1, None, 0x51322d0)
    ]:
        words = struct.unpack('<QQQQ', read(im, slot, 32))
        check(words == (0, size, align, 0) and rel.get(slot) == drop and rel[slot+24] == fmt, 'vtable')
        tables[hex(slot)] = [hex(drop) if drop else None, size, align, hex(fmt)]
    resolved = {k: [hex(v), hex(rel[v]) if v in rel else 'GLOB_DAT memcpy'] for k, v in GOT.items()}
    return {'got': resolved, 'resume': [hex(addr), '0x64ee178', '_Unwind_Resume'],
            'locations': {hex(k): v for k, v in locs.items()}, 'vtables': tables, 'literal': MSG.decode(),
            'relative_xrefs': [[hex(k), hex(v)] for k,v in rel.items() if v in TWIN]}


def callers(im):
    # Candidate E8/E9 bytes must decode on an instruction boundary from their containing FDE.
    base, data = im.text_bytes()
    out = []
    for opcode in (b'\xe8', b'\xe9'):
        pos = -1
        while True:
            pos = data.find(opcode, pos+1)
            if pos < 0 or pos + 5 > len(data):
                break
            va = base + pos
            dst = va + 5 + struct.unpack_from('<i', data, pos+1)[0]
            if dst not in TWIN:
                continue
            start, end = im.fde(va)
            ins, = [i for i in CS.disasm(read(im, start, end-start), start)
                    if i.address == va and i.size == 5 and i.operands[0].imm == dst]
            out.append([hex(start), hex(end), hex(va), ins.mnemonic, hex(dst)])
    return sorted(out)


def decode(code, base):
    insns = list(CS.disasm(code, base))
    check(sum(i.size for i in insns) == len(code), 'truncated instruction stream')
    starts = {i.address for i in insns}
    calls, refs, forks = {}, {}, []
    loads, indirect = {}, {}
    producers = {}
    destinations = {i.operands[0].imm for i in insns if i.mnemonic.startswith('j')}
    for i in insns:
        off = i.address-base
        if i.address in destinations or i.mnemonic.startswith('j'):
            producers.clear()
        for reg in i.regs_access()[1]:
            producers.pop(reg,None)
        if i.mnemonic == 'mov' and i.operands[1].type == capstone.x86.X86_OP_MEM and i.operands[1].mem.base == capstone.x86.X86_REG_RIP:
            slot = i.address+i.size+i.disp
            check(slot == GOT['memcpy'] and i.reg_name(i.operands[0].reg) in
                  ('rbp','rbx','r12','r13','r14','r15'), 'copy import')
            producers[i.operands[0].reg] = off
            loads[off] = slot
        elif i.mnemonic == 'call':
            if i.operands[0].type == capstone.x86.X86_OP_REG:
                source = producers[i.operands[0].reg]
                indirect[off] = source
                calls[off] = loads[source]
            elif i.bytes[0] == 0xe8:
                calls[off] = i.operands[0].imm
            else:
                check(i.bytes[:2] == b'\xff\x15', 'unrecognized indirect call')
                calls[off] = i.address+i.size+i.disp
        elif i.mnemonic == 'lea' and i.operands[1].mem.base == capstone.x86.X86_REG_RIP:
            refs[off] = i.address+i.size+i.disp
        elif i.mnemonic.startswith('j'):
            check(i.operands[0].imm in starts, 'branch outside body')
            if i.mnemonic != 'jmp':
                forks.append(off)
    check(len(loads) == 1 and len(indirect) == 2, 'one memcpy import used twice')
    return insns, calls, refs, forks, loads, indirect


def machine(im, base, code, twin, table, expected=None):
    insns, calls, refs, forks, loads, indirect = decode(code, base)
    sites = {off: (roles(twin)[dst], dst) for off,dst in calls.items()}
    check(list(refs.values()) == list(LEAS), 'LEA sequence')
    check([v[0] for v in sites.values()] == ORDER, 'call role sequence')
    if expected is not None:
        operands = {off:v for off,v in calls.items() if off not in indirect}
        check(expected == (operands | loads, refs), 'relocations vs instruction fields')
    info, rows = _decode_lsda(lambda a, n: (0, table), 0, 0)
    offsets = {i.address-base for i in insns}
    check(all(a in offsets and a+n in offsets | {len(code)} and p in offsets and a+n <= len(code)
              for a,n,p,_ in rows), 'exception rows')
    pads = {}
    for off in calls:
        hits = [pad for a,n,pad,_ in rows if a <= off < a+n]
        check(len(hits) <= 1, 'overlapping exception regions')
        pads[off] = hits[0] if hits else 0
    check(insns[6].mnemonic == 'sub', 'frame')
    metadata = {
        'size': len(code), 'sha256': digest(code), 'instructions': len(insns), 'stack': insns[6].op_str,
        'copy_load': [[hex(a),hex(b)] for a,b in loads.items()],
        'register_calls': [[hex(a),hex(b)] for a,b in indirect.items()],
        'branches': list(map(hex, forks)),
        'references': [[hex(k), hex(v)] for k,v in refs.items()],
        'calls': [[hex(k), role, hex(dst), hex(pads[k])] for k, (role,dst) in sites.items()],
        'lsda_hex': info['raw_bytes_hex'], 'exception_rows': rows,
    }
    return Replay(im, base, code, sites, pads, twin*0xb70), metadata


def target(im, twin):
    base = TWIN[twin]
    _, end = im.exact_fde(base)
    check(end-base == 2868, 'FDE extent')
    cie, fde, lsda = 0x103d604, (0x13898b0, 0x138985c)[twin], (0x3d69e0, 0x3d6934)[twin]
    c, f = (read(im, addr, 4+u32(im.blob, im.offset(addr))) for addr in (cie, fde))
    check(c[8:13] == b'\x01zPLR' and fde+4-u32(f,4) == cie and fde+8+u32(f,8) == base and
          u32(f,12) == end-base and f[16] == 4 and fde+17+struct.unpack_from('<i',f,17)[0] == lsda,
          'FDE links')
    engine, rec = machine(im, base, read(im, base, end-base), twin, read(im, lsda, 1024))
    rec.update(start=hex(base), end=hex(end), file_offset=hex(im.offset(base)), cie=hex(cie),
               fde=hex(fde), lsda=hex(lsda), cie_hex=c.hex(), fde_hex=f.hex())
    return engine, rec


# Based on the repo's MIT helper in RE-006-i3915-children/verify.py.
def frame_parts(obj, idx):
    eh = obj.get_section_by_name('.eh_frame').data()
    rel = obj.get_section_by_name('.rela.eh_frame')
    syms = obj.get_section(rel['sh_link'])
    links = {r['r_offset']: syms.get_symbol(r['r_info_sym']) for r in rel.iter_relocations()
             if r['r_info_type'] == 2 and r['r_addend'] == 0}
    pc, = [i for i, s in links.items() if s['st_shndx'] == idx]
    f = pc-8
    c = pc-4-u32(eh,pc-4)
    cie = eh[c:c+4+u32(eh,c)]
    fde = eh[f:f+4+u32(eh,f)]
    table = obj.get_section(links[pc+9]['st_shndx'])
    check(u32(fde,8) == links[pc]['st_value'] == 0 and u32(fde,12) == obj.get_section(idx).data_size,
          'object PC and size')
    check(len(cie) == 32 and fde[16] == 4 and links[c+19].name == 'DW.ref.rust_eh_personality'
          and u32(cie,19) == u32(fde,17) == links[pc+9]['st_value'] == 0
          and table.name == '.gcc_except_table'+obj.get_section(idx).name[5:]
          and obj.get_section_by_name('.rela'+table.name) is None, 'object LSDA')
    return cie, fde, table.data()


def symbol_name(obj, sym):
    return sym.name or obj.get_section(sym['st_shndx']).name


def data_role(obj, syms, sym, expected):
    section = obj.get_section(sym['st_shndx'])
    check(sym['st_value'] == 0, 'data symbol offset')
    data = section.data()
    rel = obj.get_section_by_name('.rela'+section.name)
    if expected == LEAS[0]:
        check(data == MSG and rel is None, 'source panic literal')
        return 'unwrap_message'
    links = {}
    for r in rel.iter_relocations():
        check(r['r_info_type'] == 1 and r['r_addend'] == 0, 'absolute data relocation')
        links[r['r_offset']] = syms.get_symbol(r['r_info_sym'])
    if expected in LOCS:
        check(list(links) == [0] and len(data) == 24, 'object location')
        n, line, col = struct.unpack_from('<QII', data, 8)
        path = obj.get_section(links[0]['st_shndx']).data()
        i = links[0]['st_value']
        check(path[i:i+n] == b'probe.rs', 'object path')
        src = (HERE/'probe.rs').read_text(encoding="utf-8").splitlines()
        check(src[line-1][col-1:].startswith('unwrap()'), 'object unwrap position')
        func = next(row for row in reversed(src[:line-1]) if 'fn ' in row)
        method = 'remove'
        check('fn '+method in func, 'object unwrap context')
        return f'probe.rs:{line}:{col}'
    words = struct.unpack('<QQQQ', data)
    names = {k: symbol_name(obj, v) for k,v in links.items()}
    check(expected == 0x64a35e0 and words == (0,0,1,0) and list(names) == [24]
          and 'TryFromIntError' in names[24], 'integer error vtable')
    return names


def objrole(name,twin):
    for suffix,key in [
        ('..Event$GT$','drop_event'), ('..Row$GT$','drop_row'),
        ('..Terms$GT$','drop_terms'), ('..Level$GT$','drop_level'),
        ('8grow_one','grow'), ('_rjem_sdallocx','free'), ('_rjem_malloc','malloc'),
        ('unwrap_failed','unwrap'), ('_Unwind_Resume','resume'), ('panic_in_cleanup','abort'),
        ('handle_error','alloc_error'), ('5clone','clone')]:
        if suffix in name: return key
    if 'counter'+str(twin)+'17h' in name:return 'counter'
    for k in set(GOT)|set(DIRECT):
        if k==name or str(len(k))+k+'17h' in name:return k
    raise ValueError('unclassified symbol '+name)


def bind(obj, sym, twin, base, *, main=True, recursive=None):
    section = obj.get_section(sym['st_shndx'])
    raw = section.data()
    check(sym['st_info']['type'] == 'STT_FUNC' and sym['st_value'] == 0 and len(raw) == sym['st_size'],
          'whole object function')
    relas = obj.get_section_by_name('.rela'+section.name)
    syms = obj.get_section_by_name('.symtab')
    code, records = bytearray(raw), []
    refs, calls = {}, {}
    used = set()
    for r in relas.iter_relocations() if relas else []:
        off, kind = r['r_offset'], r['r_info_type']
        s = syms.get_symbol(r['r_info_sym'])
        name = symbol_name(obj, s)
        check(kind in (2,4,9) and r['r_addend'] == -4 and raw[off:off+4] == bytes(4)
              and not used.intersection(range(off,off+4)), 'RELA field')
        used.update(range(off,off+4))
        if kind == 2:
            dst = LEAS[len(refs)]
            label = data_role(obj, syms, s, dst)
            check(main and raw[off-2] == 0x8d, 'data LEA')
            refs[off-3] = dst
        else:
            label = objrole(name, twin)
            cached = kind == 9 and label == 'memcpy' and raw[off-2] == 0x8b
            check(cached or (kind == 4 and label in direct(twin) and raw[off-1] == 0xe8)
                  or (kind == 9 and label in GOT and (raw[off-2:off] == b'\xff\x15' or
                      (not main and label == 'free' and raw[off-2:off] == b'\xff\x25'))), 'call relocation')
            dst = (direct(twin) | GOT)[label]
            if recursive is not None and label == 'drop_row':
                check(kind == 4 and name == sym.name, 'self symbol')
                dst = recursive
            calls[off-(3 if cached else 1 if kind == 4 else 2)] = dst
        struct.pack_into('<i', code, off, dst-base-off-4)
        records.append([hex(off), kind, -4, name, label, hex(dst)])
    return raw, bytes(code), records, (calls, refs)


def functions(objects):
    for obj in objects:
        for s in obj.get_section_by_name('.symtab').iter_symbols():
            if s['st_info']['type'] == 'STT_FUNC' and s['st_size']:
                yield obj, s


def candidate(im, objects, twin):
    name = ('low','high')[twin]
    obj, sym = next((obj,s) for obj,s in functions(objects) if s.name == name)
    base = 0x7100000 + twin*0x10000
    raw, code, relas, expect = bind(obj, sym, twin, base)
    c, f, table = frame_parts(obj, sym['st_shndx'])
    engine, rec = machine(im, base, code, twin, table, expect)
    rec.update(symbol=name, synthetic_base=hex(base), unplaced_sha256=digest(raw),
               compiler_relas=relas, cie_hex=c.hex(), fde_hex=f.hex())
    return engine, rec, raw


def inner_comparisons(im, objects):
    # The search adapter tail-jumps to binary_search_by. Row has a second,
    # larger instantiation in the CGUs. Do not substitute it for the direct callee.
    out = {}
    for name, needle, n in [('search', '16binary_search_by17h', 357),
                            ('clone', '5clone17h', 166),
                            ('drop_row', 'drop_in_place$LT$event..Row$GT$', 297)]:
        (obj, s), = [(obj,s) for obj,s in functions(objects) if needle in s.name and s['st_size'] == n]
        addr = DIRECT[name]
        start, end = im.exact_fde(addr)
        raw, placed, relas, _ = bind(obj, s, 0, addr, main=False)
        captured = read(im, start, end-start)
        check(len(placed) == len(captured), 'equal nested extents')
        out[name] = dict(va=hex(start), symbol=s.name, unplaced_hex=raw.hex(), relas=relas,
                         target_sha256=digest(captured), placed_sha256=digest(placed),
                         placed_equal=placed == captured,
                         placed_differences=[hex(i) for i,(a,b) in enumerate(zip(placed,captured)) if a!=b])
    # The nested Row destructor in both #115 FDEs calls the same canonical
    # recursive instance. Verify those four calls and both raw comparisons.
    rec = 0x5b1e430
    for base in [rec, DIRECT['drop_row']]:
        _, end = im.exact_fde(base)
        captured = read(im, base, end-base)
        for off in (0x60,0xd0):
            call = next(CS.disasm(captured[off:], base+off))
            check(call.bytes[0] == 0xe8 and call.operands[0].imm == rec, 'recursive target')
        _, placed, relas, _ = bind(obj, s, 0, base, main=False, recursive=rec)
        check(captured == placed, 'recursive Row placement')
        out['row_recursive_at_'+hex(base)] = {'sha256': digest(placed), 'relas': relas}
    check(out['clone']['placed_equal'] and out['search']['placed_equal'] and
          len(out['drop_row']['placed_differences']) == 8, 'nested comparisons')
    return out


def load_objects(folder):
    return [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(folder).glob('probe.probe.*.rcgu.o'))]



def helper_boundaries(im, objects):
    # Target FDEs for all non-imports and symbol sizes for generated private
    # Rust adapters. Do not confuse an adapter with a helper implementation.
    starts = {**DIRECT, **DYNAMIC, 'counter0': 0x5913430, 'counter1': 0x5913b20}
    del starts['resume']  # PLT
    result = {}
    for role, va in starts.items():
        _, end = im.exact_fde(va)
        result[role] = {'start': hex(va), 'end': hex(end), 'size': end-va,
                        'sha256': digest(read(im, va, end-va))}
    for obj, sym in functions(objects):
        k = sym.name
        if k.startswith('_ZN5probe'):
            section = obj.get_section(sym['st_shndx'])
            rel, = obj.get_section_by_name('.rela'+section.name).iter_relocations()
            syms = obj.get_section_by_name('.symtab')
            callee = symbol_name(obj, syms.get_symbol(rel['r_info_sym']))
            if '16binary_search_by17h' in callee:
                role = 'search'
                check(section.data() == bytes.fromhex('e900000000') and
                      (rel['r_info_type'],rel['r_offset'],rel['r_addend']) == (4,1,-4),
                      'search adapter')
            else:
                role = callee
                check(role in starts and section.data() == bytes.fromhex('ff2500000000') and
                      (rel['r_info_type'],rel['r_offset'],rel['r_addend']) == (9,2,-4),
                      'helper adapter')
            check(str(len(role))+role+'17h' in k, 'adapter name')
            result[role]['adapter'] = [k, sym['st_size'], callee]
        if 'drop_in_place' in k and '.llvm.' not in k:
            for suffix, role in [('..Row$GT$', 'drop_row'), ('..Terms$GT$', 'drop_terms'),
                                 ('..Event$GT$', 'drop_event'),
                                 ('..Level$GT$', 'drop_level')]:
                if suffix+'17h' in k:
                    result[role]['local_glue'] = [k, sym['st_size']]
    check(sum('adapter' in row for row in result.values()) == 17 and
          sum('local_glue' in row for row in result.values()) == 4, 'adapter and local glue counts')
    return result


def coverage(engine, seen):
    insns, calls, _, forks, _, _ = decode(engine.code, engine.base)
    check(set(calls) == engine.hits, 'unobserved call PCs')
    missed = [(hex(off), b) for off in forks for b in (False,True) if (off,b) not in engine.forks]
    unreachable = [hex(i.address-engine.base) for i in insns if i.address not in seen]
    return {'seen_instructions': len(seen), 'unseen_instructions': unreachable, 'seen_calls': len(calls),
            'leaf_searches': engine.search.count, 'leaf_instructions': len(engine.search.seen),
            'seen_arms': len(engine.forks), 'unseen_arms': missed}


def pair_deltas(a, b):
    # Explain every pairwise difference, separately inside the target pair and
    # inside the Rust pair. The two unequal-length programs are never aligned.
    check(len(a.code) == len(b.code) and a.pads == b.pads, 'pair size or pads')
    first, second = [decode(m.code,m.base) for m in (a,b)]
    check(first[2:] == second[2:] and list(first[1]) == list(second[1]), 'pair data and branch sites')
    diffs = []
    for i,j in zip(first[0],second[0],strict=True):
        off = i.address-a.base
        check(off == j.address-b.base and i.size == j.size and i.mnemonic == j.mnemonic, 'pair instructions')
        if off in a.sites:
            check(a.sites[off][0] == b.sites[off][0] and i.bytes[0] == j.bytes[0], 'pair call kinds')
        elif off in first[2] or off in first[4]:
            check(i.bytes[:-4] == j.bytes[:-4], 'pair data LEAs')
        elif i.bytes != j.bytes:
            d = i.disp_offset
            check(i.disp_size == j.disp_size == 4 and i.disp == 0xa58
                  and j.disp == i.disp + 0xb70 and i.bytes[:d] == j.bytes[:d]
                  and i.bytes[d+4:] == j.bytes[d+4:], 'unexplained pair difference')
            diffs.append([hex(off), hex(i.disp), hex(j.disp)])
    check(len(diffs) == 1, 'wrong world delta count')
    return diffs


FLAGS = ['rustc', '+1.95.0', '--edition=2021', '-Copt-level=3', '-Crelocation-model=pic',
         '-Coverflow-checks=yes', '-Cembed-bitcode=yes']
COMMANDS = [FLAGS + ['--crate-type=rlib', '-Ccodegen-units=1', 'event.rs'],
            FLAGS + ['--crate-type=staticlib', '-Ccodegen-units=16', '-Csave-temps',
                     '-Clto=thin', 'probe.rs', '--extern', 'event=libevent.rlib']]


def registry(records):
    rows = []
    prefix = str(HERE.relative_to(ROOT))
    for i, base in enumerate(TWIN):
        a, b = records['target'][i], records['rust'][i]
        check(a['size'] != b['size'], 'mismatch registration requires unequal extents')
        rows.append({
            'id': f'node115-i3915-levelspot-{base:x}', 'target': 'node115', 'component': 'orderbook',
            'label': f'Spot pending and resting removal {base:#x}',
            'source_kind': 'rustc 1.95.0 ThinLTO unplaced compiler section',
            'start': base, 'end': base + a['size'], 'target_body_sha256': a['sha256'],
            'evidence': prefix+'/records.json', 'comparison_mode':'extent-mismatch',
            'boundary_basis': 'Complete #115 FDE, decoded calls and LSDA, Rust STT_FUNC and bounded replay',
            'source': {'path': prefix+'/unplaced.bin', 'encoding': 'binary', 'offset': i*b['size'],
                       'length': b['size'], 'body_sha256': b['unplaced_sha256']},
        })
    return {'schema_version': 1, 'windows': rows}


TAIL = '-Cllvm-args=-tail-merge-size=2'


def build(mode='main'):
    with tempfile.TemporaryDirectory(dir=os.environ.get('WORK',ROOT/'work'), prefix='levelspot-') as d:
        for name in ['event.rs','probe.rs']:
            shutil.copyfile(HERE/name, Path(d)/name)
        if mode == 'original':
            # Negative control for confusing the two quantity fields.
            probe = Path(d)/'probe.rs'
            text = probe.read_text(encoding="utf-8")
            check(text.count('Some((order.terms, order.size))') == 1, 'quantity control site')
            probe.write_text(text.replace('Some((order.terms, order.size))','Some((order.terms, order.original))'), encoding="utf-8")
        subprocess.run(COMMANDS[0],cwd=d,check=True)
        subprocess.run(COMMANDS[1]+([] if mode == 'plain' else [TAIL]),cwd=d,check=True)
        return load_objects(d)


def partitions(m):
    groups = {}
    for index, off in enumerate(m.sites):
        groups.setdefault(m.pads[off], []).append(index)
    return list(groups.values())


def helpers(im):
    from ledger import CONVERT, RELEASE, COUNTERS, EDGES
    result = {}
    for base in [DIRECT['search'], RELEASE, CONVERT, *COUNTERS]:
        _, end = im.exact_fde(base)
        data = read(im,base,end-base)
        insns = list(CS.disasm(data,base))
        check(sum(i.size for i in insns) == len(data),'helper decoding')
        edges = []
        for ins in insns:
            if ins.mnemonic != 'call':
                continue
            if ins.bytes[0] == 0xe8:
                slot, dst = None, ins.operands[0].imm
            else:
                check(ins.bytes[:2] == b'\xff\x15','helper call encoding')
                slot = ins.address+ins.size+ins.disp
                dst = im.relative()[slot]
                check(EDGES.get(slot, 0x1680bd0 if slot == 0x64df770 else None) == dst,
                      'unexpected helper reference')
            edges.append([hex(ins.address),hex(slot) if slot else None,hex(dst)])
        result[hex(base)] = dict(end=hex(end),sha256=digest(data),instructions=len(insns),edges=edges)
    return result


def replay(engines):
    fixtures = list(cases())
    check(len(fixtures) == len(set(fixtures)) == 385, 'case identity')
    trace = ['id\tinputs\t[helpers,outcome,length,grown,event,journal_lengths,hold,counters]\ttarget_memcpy\trust_memcpy']
    seen = [set() for _ in engines]
    outcomes, holds = Counter(), Counter()
    removals, copy_differences = 0,0
    for i, case in enumerate(fixtures):
        results = []
        for j, engine in enumerate(engines):
            result = engine.replay(case)
            seen[j].update(engine.seen)
            if j:
                check(result == results[0],('differential',i,case,j,result,results[0]))
            results.append(result)
        a,b,c,d = [m.copies for m in engines]
        check(a == b and c == d, 'pair copy lengths')
        if a != c:
            check(case.path != 'slab' and [208 if n == 216 else n for n in a] == c,'waiting transfer lengths')
            copy_differences += 1
        outcomes[str(result[1])] += 1
        if result[-2]:
            holds[result[-2][0]] += 1
        if result[-1]:
            removals += int(result[-1][-1])
        fields = [json.dumps(v,separators=(',',':')) for v in (i,asdict(case),result,a,c)]
        trace.append('\t'.join(fields))
    cov = [coverage(m,s) for m,s in zip(engines,seen)]
    for m,record in zip(engines,cov):
        record.update(counter_runs=m.counters.count,counter_instructions=len(m.counters.seen),
                      release_runs=m.ledger.count,release_instructions=len(m.ledger.seen))
    check(cov[0] == cov[1] and cov[2] == cov[3], 'coverage by layout')
    check(cov[0]['seen_instructions'] == 548 and cov[0]['seen_arms'] == 57 and
          cov[0]['counter_instructions'] == 141 and cov[0]['release_instructions'] == 163, 'target coverage')
    return dict(cases=len(fixtures), outcomes=dict(outcomes), hold_results=dict(holds),
                secondary_removals=removals, transfer_differences=copy_differences,
                target=cov[0], rust=cov[2]), ('\n'.join(trace)+'\n').encode()


def controls(engine):
    # Counterfactuals use synthetic fixture changes only. The same checks apply
    # to both #115 layouts and both independently compiled Rust functions.
    baseline = engine.replay(Case())
    pending = engine.replay(Case(path='trigger'))
    skip = engine.replay(Case(counted=0))
    unlisted = engine.replay(Case(unlisted=1))
    alternate = engine.replay(Case(side=1,hold=17))
    other_kind = engine.replay(Case(kind=266))
    overflow = engine.replay(Case(side=1,remaining=(1<<64)-1))
    zero = engine.replay(Case(remaining=0,volume=0,secondary='ring'))
    tag = engine.replay(Case(slot='noresult'))
    large = engine.replay(Case(asset=10000))
    hypotheses = {
        'moved_side_price_size': ['release',1,31360,177] in baseline[0] and
            baseline[-2] == ['debit',2,177000,1234567,1057567,False],
        'zero_waiting_volume_updates': ['release',0,31337,0] in pending[0] and
            pending[-2] == ['debit',3,0,1234567,1234567,False],
        'missing_index_keeps_release': skip[-1] is None and baseline[-2] == skip[-2],
        'absent_terms_no_publication': tag[1] == 0 and tag[2] == 1 and tag[-2:] == [None,None],
        'kind_is_full_width': baseline[-1] == [2,2,2,False] and other_kind[-1] == [2,3,3,False],
        'shortfall': alternate[-2] == ['debit',3,5550720,17,0,True],
        'overflow': overflow[-2] == ['overflow'] and overflow[1] == 1,
        'zero_and_ring_remove': zero[-1] == [0,0,0,True] and zero[-2][2] == 0,
        'metadata_fault_after_event': unlisted[1] == 'resume' and unlisted[2] == 2 and
            unlisted[-2] == ['metadata'] and unlisted[0][-2:] == ['drop_terms','resume'],
        'full_asset_index': large[-2] == ['bounds'] and large[2] == 2,
    }
    check(all(hypotheses.values()), ('controls',hypotheses))
    return hypotheses


def variants(im):
    out, bins = {},bytearray()
    for mode in ['plain','original']:
        objs = build(mode)
        rows = []
        for i in (0,1):
            m, rec, raw = candidate(im,objs,i)
            rows.append({'offset':len(bins),**rec})
            bins.extend(raw)
            if mode == 'plain':
                check(len(raw) == 2832 and m.replay(Case())[1] == 1, 'plain reference')
                continue
            check(len(raw) == 2863,'negative extent')
            check(m.replay(Case(path='trigger'))[1] == 1,'unaffected waiting control')
            try:
                m.replay(Case())
            except ValueError as exc:
                name, failure, regs = exc.args[0]
                check((name,failure) == ('release','arguments') and int(regs[-1],16) == 300,
                      'unexpected negative')
                rows[-1]['detected_release_quantity'] = 300
            else:
                raise ValueError('original quantity substitution undetected')
        out[mode] = rows
    return out, bytes(bins)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write',action='store_true',help='refresh packet outputs including the local candidates')
    args = parser.parse_args()
    im = x.load_image(expected=SHA)
    print('RE-006 #3915 spot removal node #115 SHA-256', SHA)
    print(platform.system(),platform.machine(),'Python',platform.python_version(),
          'capstone',capstone.__version__,'pyelftools',elftools.__version__)
    print(subprocess.check_output(['rustc','+1.95.0','-Vv'],text=True).strip())
    for cmd in [COMMANDS[0],COMMANDS[1]+[TAIL]]:
        print(' '.join(cmd))
    meta = {'target_sha256': SHA, 'links': target_links(im), 'callers': callers(im), 'helpers': helpers(im)}
    check(len(meta['callers']) == 8 and not meta['links']['relative_xrefs'], 'direct caller count')
    print('Direct call sites', len(meta['callers']), 'RELATIVE references',len(meta['links']['relative_xrefs']))
    engines, target_meta = zip(*(target(im,i) for i in (0,1)))
    meta['target'] = target_meta
    meta['target_world_deltas'] = pair_deltas(*engines)
    check(target_meta[0]['lsda_hex'] == target_meta[1]['lsda_hex'], 'target LSDA twin')
    for i in range(2):
        source = build()
        rust, rust_meta, symbols = zip(*(candidate(im,source,j) for j in (0,1)))
        result = (rust_meta,symbols,inner_comparisons(im,source),helper_boundaries(im,source))
        if i:
            check(result == previous, 'repeated Rust object comparison')
        previous = result
    print('Two clean builds agree on both symbols, RELAs, placements, CIEs, FDEs, LSDA and nested comparisons')
    meta['rust'] = rust_meta
    meta['nested'] = previous[2]
    meta['helper_boundaries'] = previous[3]
    meta['rust_world_deltas'] = pair_deltas(*rust)
    a,b,c,d = map(partitions,[*engines,*rust])
    check(a == b and c == d, 'pad groups by layout')
    xgroups, ygroups = (set(map(tuple,g)) for g in (a,c))
    check(xgroups - ygroups == {(9,16,17)} and ygroups - xgroups == {(9,), (16,17)},
          'landing pad difference')
    meta['pad_groups_by_call_index'] = {'target':a,'rust':c}
    for a,b in zip(target_meta,rust_meta):
        print(a['start'],a['end'],'target',a['size'],a['sha256'],'Rust',b['size'],b['unplaced_sha256'])
        print('  calls',len(a['calls']),len(b['calls']),'data',len(a['references']),len(b['references']),
              'LSDA rows',len(a['exception_rows']),len(b['exception_rows']),'extent mismatch')
    print('Target pad for calls 9,16,17 split in Rust as 9 and 16,17. Zero-based indexing.')
    print('Nested search raw and clone placed match. Row-local recursion differs in 8 bytes.')
    print('Row recursive binding 0x5b1e430 reproduces 0x5953470 and 0x5b1e430.')
    meta['alternates'], alternate = variants(im)
    for mode,rows in meta['alternates'].items():
        print(mode,'variant sizes',[r['size'] for r in rows],'observed wrong quantities',
              [r['detected_release_quantity'] for r in rows if 'detected_release_quantity' in r])
    all_engines = [*engines,*rust]
    meta['replay'], traces = replay(all_engines)
    print('Replay per program',json.dumps(meta['replay'],sort_keys=True))
    meta['controls'] = [controls(m) for i,m in enumerate(all_engines)]
    print('Controls detected per program', [len(t) for t in meta['controls']])
    def encoded(o):
        return (json.dumps(o,indent=2)+'\n').encode()
    outputs = {
        HERE/'records.json':encoded(meta), HERE/'traces.tsv':traces, HERE/'unplaced.bin':b''.join(symbols),
        HERE/'synthetic.bin':b''.join(e.code for e in rust), HERE/'alternates.bin':alternate,
        HERE/'candidates.json': encoded(registry(meta)),
    }
    for p,data in outputs.items():
        if args.write:
            p.write_bytes(data)
        check(p.read_bytes() == data, 'output drift: '+str(p))
        print(p.name,len(data),digest(data))
    print('No wrapper byte identity, helper closure, component gate or ELF claim.')


if __name__ == '__main__':
    main()
