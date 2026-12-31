# SPDX-License-Identifier: MIT
"""RE-007 #3916. Independent resolution of all five oracle policy overrides."""
import io
import json
import os
from pathlib import Path
import platform
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DURATION = Path('research/work-items/RE-007-risk-duration-115')
dur = runpy.run_path(str(DURATION/'verify.py'))
require, sha, code, read, frames, symbol_body, flip, reject = (
    dur[k] for k in ('require', 'sha', 'code', 'read', 'frames', 'symbol_body', 'flip', 'fail_if_accepted'))
from byte_progress import compare
from fde_extents import eh_frame_records

VA, END, SLOT = 0x4209a50, 0x4209b72, 0x64e8cc0
# Offset of each 4-byte PLT32 field -> role, reference helper VA and extent.
HELPERS = {0x3a: ('search_tree', 0x35bde50, 338), 0x73: ('binary_search_by', 0x455bfa0, 743)}
CALLERS = {
    0x366e7fc: (0x366e7a0, 0x366ebd1),
    0x366ef1e: (0x366ebe0, 0x366f163),
    0x366f63e: (0x366f430, 0x366f8ff),
    0x366f966: (0x366f900, 0x366fbe4),
}
COMMANDS = [dur['FLAGS'] + args for args in
            (' --crate-type=rlib books.rs', ' --extern books=libbooks.rlib -Csave-temps config.rs')]
EXPECTED = 'hits=960 misses=966 five-field masks=32'


def sites(blob, addr):
    seq = code(blob, addr)
    starts = {i.address for i in seq}
    require(seq[-1].mnemonic == 'ret' and sum(i.mnemonic == 'ret' for i in seq) == 1, 'return')
    hits = {}
    for i in seq:
        require('rip' not in i.op_str, 'unexpected data')
        if i.mnemonic == 'call':
            require(i.size == 5 and i.imm_offset == 1 and i.imm_size == 4 and
                    i.operands[0].type == capstone.CS_OP_IMM, 'call geometry')
            hits[i.address + 1 - addr] = i.operands[0].imm
        if i.group(capstone.CS_GRP_JUMP):
            require(i.operands[0].type == capstone.CS_OP_IMM and
                    i.operands[0].imm in starts, 'internal branch')
    require(list(hits) == list(HELPERS), 'call fields')
    return hits


def target_sites(blob):
    require(sites(blob, VA) == {p: a for p, (_, a, _) in HELPERS.items()}, 'target helper')


def callers(image, fdes, slots):
    require([s for s in slots if slots[s] == VA] == [SLOT], 'dispatch slot')
    text = image.get_section_by_name('.text')
    blob = text.data()
    found = []
    i = 0
    while (i := blob.find(b'\xff\x15', i)) != -1:
        pc = text['sh_addr'] + i
        if i+6 <= len(blob) and pc + 6 + struct.unpack_from('<i', blob, i+2)[0] == SLOT:
            found.append(pc)
        i += 1
    require(found == list(CALLERS), 'slot users')
    for site, (start, end) in CALLERS.items():
        require(fdes[start]['end'] == end, 'caller extent')
        seq = code(read(image, start, end-start), start)
        by_pc = {i.address: i for i in seq}
        call = by_pc[site]
        require(call.mnemonic == 'call' and site+call.size+call.disp == SLOT, 'caller')
        for i in seq:
            if site-33 <= i.address < site+45:
                print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
    # Tie the fourth user's alert location to the reference oracle source.
    loc = by_pc[0x366fbbe]
    addr = loc.address + loc.size + loc.disp
    require(loc.mnemonic == 'lea' and addr == 0x6468b20 and
            read(image, addr, 24) == dur['LOCATION'] and slots[addr] == 0x447094 and
            read(image, slots[addr], len(dur['PATH'])) == dur['PATH'].encode(), 'risk anchor')


def edges(obj, body):
    require(sites(body, 0) == {p:p+4 for p in HELPERS}, 'source operands')
    tab = obj.get_section_by_name('.rela.text.resolved')
    symtab = obj.get_section(tab['sh_link'])
    rows = []
    for r in tab.iter_relocations():
        pos = r['r_offset']
        role = HELPERS[pos][0]
        sym = symtab.get_symbol(r['r_info_sym'])
        require((r['r_info_type'], r['r_addend'], sym['st_value']) == (4, -4, 0)
                and f'{len(role)}{role}17h' in sym.name and body[pos:pos+4] == bytes(4),
                'object PLT32')
        rows.append(dict(offset=pos, width=4, kind=4, addend=-4, symbol=sym.name))
    require([r['offset'] for r in rows] == list(HELPERS), 'relocation count')
    return rows


def build(source, image, fdes, mutation=None):
    with tempfile.TemporaryDirectory(dir=os.environ.get('W', 'work')) as tmp:
        root = Path(tmp).resolve()
        if mutation:
            old, new = mutation
            require(source.count(old)==1, 'control site')
            source = source.replace(old,new)
        (root/'config.rs').write_text(source)
        (root/'cases.rs').write_bytes((HERE/'cases.rs').read_bytes())
        (root/'books.rs').write_bytes((DURATION/'books.rs').read_bytes())
        for command in COMMANDS:
            subprocess.run(command.split(), cwd=root, check=True)
        funcs = {}
        for path in root.glob('config.config*.rcgu.o'):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            require(obj['e_machine'] == 'EM_X86_64' and obj['e_type'] == 'ET_REL', 'object')
            for sym in obj.get_section_by_name('.symtab').iter_symbols():
                if sym['st_info']['type'] == 'STT_FUNC' and sym['st_size']:
                    funcs[sym.name] = (obj, sym)
        obj, sym = funcs['resolved']
        body = symbol_body(obj,sym)
        result = subprocess.run(['./config'], cwd=root, text=True, capture_output=True,
                                env=dict(os.environ, RUST_BACKTRACE='0'))
        if mutation:
            require(result.returncode != 0 and 'assertion' in result.stderr, 'fixture corruption')
            print('negative',old,'->',new,'rejected by fixtures',len(body),sha(body))
            if old != 'k.cmp(&key)':
                return body
        else:
            require(result.returncode == 0 and result.stdout.strip() == EXPECTED and
                    not result.stderr, 'fixture run')
            print('linked fixtures PASS', result.stdout.strip())
        rows = edges(obj,body)
        linked = ELFFile(io.BytesIO((root/'config').read_bytes()))
        symbols = {s.name:s for s in linked.get_section_by_name('.symtab').iter_symbols()
                   if s['st_info']['type']=='STT_FUNC' and s['st_size']}
        fn = symbols['resolved']
        start = fn['st_value']
        rebuilt = read(linked, start, fn['st_size'])
        require(compare(body,rebuilt,rows)['relocation_qualified'], 'linked body')
        linked_sites = sites(rebuilt, start)
        controls = {}
        unwind = {'resolved': frames(obj,sym,image,fdes[VA])}
        for row in rows:
            pos, name = row['offset'], row['symbol']
            role, va, size = HELPERS[pos]
            helper, fun = funcs[name]
            # The fixture tree insert and resolved lookup may share one
            # section. Require the alias and its canonical STT_FUNC to span
            # precisely that same section in the same compilation unit.
            section = helper.get_section(fun['st_shndx'])
            if section.name != '.text.' + name:
                canonical = section.name.removeprefix('.text.')
                owner, symbol = funcs[canonical]
                require(owner is helper and symbol['st_shndx'] == fun['st_shndx'] and
                        fun['st_value'] == 0 and fun['st_size'] == section.data_size and
                        role in canonical, 'search alias')
                fun = symbol
            candidate = symbol_body(helper,fun)
            destination = linked_sites[pos]
            require(destination == symbols[name]['st_value'] and
                    read(linked,destination,len(candidate)) == candidate, 'linked helper')
            if mutation and role == 'binary_search_by':
                require(candidate != read(image,va,size), 'changed search')
                print('changed search',len(candidate),sha(candidate))
                return body
            require(not helper.get_section_by_name('.rela' + section.name) and
                    candidate == read(image,va,size), 'raw helper')
            unwind[role] = frames(helper,fun,image,fdes[va])
            controls[role] = dict(**fdes[va],size=size,sha256=sha(candidate),section=section.name)
        return body, rows, controls, unwind


def main():
    data = dur['NODE'].read_bytes()
    require(sha(data) == dur['SHA'], 'target')
    print('RE-007 #3916 risk policy #115', sha(data), 'base', dur['BASE'])
    print('python3 -B research/work-items/RE-007-risk-duration-policy-115/verify.py')
    print('Python',platform.python_version(),'Capstone',capstone.__version__,
          'pyelftools',elftools.__version__)
    print(subprocess.check_output(['rustc','+1.95.0','-vV'],text=True).strip())
    image = ELFFile(io.BytesIO(data))
    fdes = {r['start']:r for r in eh_frame_records(data)[1]}
    text = image.get_section_by_name('.text')
    for start, size in [(VA,END-VA),*((va,n) for _,va,n in HELPERS.values())]:
        require(fdes[start]['end']==start+size and text['sh_addr']<=start and
                start+size<=text['sh_addr']+text.data_size,'text extent')
        print('FDE', hex(start), hex(start+size), 'file', hex(next(image.address_offsets(start))),
              'sha256', sha(read(image,start,size)))
    slots = dur['relmap'](image)
    callers(image,fdes,slots)
    node = read(image, VA, END-VA)
    target_sites(node)
    for i in code(node,VA):
        print(f'{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}'.rstrip())
    inputs = {p.name:sha(p.read_bytes()) for p in
              (HERE/'config.rs', HERE/'cases.rs', DURATION/'books.rs', DURATION/'verify.py')}
    print(inputs)
    for cmd in COMMANDS:
        print(cmd)
    print('./config')
    source = (HERE/'config.rs').read_text()
    first = build(source,image,fdes)
    require(first == build(source,image,fdes), 'repeat')
    body, rows, helpers, unwind = first
    result = compare(body,node,rows)
    require(result['raw_equal_bytes']==283 and result['equal_non_relocation_bytes']==282 and
            result['relocation_qualified'], 'match')
    print('raw object', body.hex())
    print('raw 283/290, outside PLT32 282/282, raw search helpers 338/338 and 743/743')
    for row in rows:
        pos = row['offset']
        print(row, '->', hex(HELPERS[pos][1]))
        reject('target helper', target_sites, flip(node,pos))
        require(not compare(body,node,[row])['relocation_qualified'], 'missing PLT32')
    reject('dispatch slot', callers, image, fdes, {**slots,SLOT:VA+1})
    reject('Unequal/empty comparison extent', compare, body[:-1], node, rows)
    for off in (0x67,0xaa,0xcf,0xf2):
        require(compare(flip(body,off),node,rows)['non_relocation_difference_offsets']==[off],
                'mode or field flip')
    print('rejected both call mutations, both dropped PLT32s, changed slot, truncation and four body flips')
    for change in [('c.enabled.unwrap_or(d.enabled)','c.enabled.unwrap_or(d.other)'),
                   ('c.mode.unwrap_or(d.mode)','c.mode.unwrap_or(Mode::Auto)'),
                   ('c.n.unwrap_or(d.n)','d.n')]:
        candidate = build(source,image,fdes,change)
        require(candidate != body, 'unchanged mutation')
    reversed_order = build(source,image,fdes,('k.cmp(&key)','key.cmp(k)'))
    require(reversed_order == body, 'isolated search control')
    print('reversed comparator preserves the entire 290-byte object but changes its deque helper')
    record = dict(target_sha256=sha(data),reference=dur['BASE'],start=VA,end=END,
                  target_body_sha256=sha(node), source_body_sha256=sha(body),source_length=len(body),
                  inputs=inputs,caller_sites=CALLERS,slot=SLOT,helpers=helpers,relocations=rows,
                  unwind=unwind,fixtures=EXPECTED,comparison=result)
    for name,raw in [('resolved.bin',body),('records.json',(json.dumps(record,indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(raw)
        require((HERE/name).read_bytes()==raw,name)
        print(name,sha(raw))


if __name__=='__main__':
    main()
