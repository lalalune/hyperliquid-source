"""#3916: oracle special-price duration check, static #115."""
import io
import json
import math
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
seq = runpy.run_path('research/work-items/RE-007-risk-clearinghouse-seq-read/verify.py')
tier, require, sha, decode, NODE = (seq[k] for k in ('tier', 'require', 'sha', 'decode', 'NODE'))
VA, END = 0x366f900, 0x366fbe4
FLAGS = 'rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Ccodegen-units=256'
LIB = FLAGS+' --crate-type=rlib books.rs'
CMD = FLAGS+' -Csave-temps -Clinker=true --extern books=libbooks.rlib evaluate.rs'
CALLS = [
    (0x366f920, 0x64e8cc8, 0x4209430, 'current'),
    (0x366f93f, None, 0x36dae30, 'discard'),
    (0x366f966, 0x64e8cc0, 0x4209a50, 'config'),
    (0x366f9cf, None, 0x35bf030, 'search_tree'),
    (0x366fa0c, None, 0x4558710, 'binary_search_by'),
    (0x366fae6, None, 0x3ce7650, 'clear'),
    (0x366fb10, None, 0x3cc83c0, 'entry'),
    (0x366fb18, None, 0x3f15c10, 'ensure'),
    (0x366fb47, 0x64e0fc0, 0x162a290, 'elapsed'),
    (0x366fbca, 0x64e4ea8, 0x4524e40, 'alert'),
]
LITERALS = [0x451210, 0x450170, 0x458dc8, 0x458d50, 0x459010, 0x6468b20]
SIZES = [8, 16, 8, 8, 8, 24]


def build(src, control=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        (root/'evaluate.rs').write_text(src)
        (root/'books.rs').write_bytes((HERE/'books.rs').read_bytes())
        subprocess.run(LIB.split(), cwd=root, check=True)
        subprocess.run(CMD.split(), cwd=root, check=True)
        funcs = {}
        for path in sorted(root.glob('evaluate.evaluate*.rcgu.o')):
            elf = ELFFile(io.BytesIO(path.read_bytes()))
            for sym in elf.get_section_by_name('.symtab').iter_symbols():
                if sym['st_size'] and sym['st_info']['type'] == 'STT_FUNC':
                    funcs[sym.name] = (elf, path, sym)
        elf, path, sym = funcs['evaluate']
        sec = elf.get_section(sym['st_shndx'])
        require(sym['st_value'] == 0 and sym['st_size'] == sec.data_size, 'symbol')
        if control:
            return sec.data()
        rules = seq['object_frames'](elf, path, sym, sec.data_size)
        require(elf.get_section_by_name('.gcc_except_table.evaluate') is None, 'LSDA')
        rows, calls, literals, helpers = [], [], [], {}
        tab = elf.get_section_by_name('.rela'+sec.name)
        for r in tab.iter_relocations():
            dst = elf.get_section(tab['sh_link']).get_symbol(r['r_info_sym'])
            name = dst.name or elf.get_section(dst['st_shndx']).name
            kind, pos = r['r_info_type'], r['r_offset']
            require(r['r_addend'] == -4 and sec.data()[pos:pos+4] == bytes(4), 'RELA')
            rows.append(dict(offset=pos, kind=kind, symbol=name, addend=-4, width=4))
            if kind == 2:
                size = SIZES[len(literals)]
                off = dst['st_value']
                literals.append(elf.get_section(dst['st_shndx']).data()[off:off+size])
            else:
                _, slot, va, label = CALLS[len(calls)]
                require(kind == (9 if slot else 4) and label in name, 'call order')
                calls.append(pos)
                if label in ('search_tree', 'binary_search_by'):
                    other, obj, fn = funcs[name]
                    body = other.get_section(fn['st_shndx'])
                    require(fn['st_value'] == 0 and fn['st_size'] == body.data_size and
                            not other.get_section_by_name('.rela'+body.name), 'helper extent')
                    helpers[va] = (body.data(), seq['object_frames'](other, obj, fn, body.data_size))
        require(len(calls) == 10 and len(literals) == 6, 'reference count')
        return sec.data(), rules, rows, literals, helpers


def edges(node, slots):
    code = list(decode(node, VA))
    require(sum(i.size for i in code) == END-VA, 'extent')
    direct = []
    literals = []
    for i in code:
        if i.mnemonic == 'call':
            if i.operands[0].type == capstone.CS_OP_IMM:
                direct.append((i.address, None, i.operands[0].imm))
            else:
                slot = i.address+i.size+i.disp
                direct.append((i.address, slot, slots.get(slot)))
        elif 'rip' in i.op_str:
            literals.append(i.address+i.size+i.disp)
    require(direct == [row[:3] for row in CALLS], 'calls')
    require(literals == LITERALS, 'literals')
    return code


def provider(blob):
    # Bind both sides of the nonzero test and the only success-tag store.
    code = {i.address: i for i in decode(blob, 0x4209430)}
    require(sum(i.size for i in code.values()) == 665, 'provider')
    for pc, expected in [
            (0x420943b, 'movq rax, xmm0'), (0x420944a, 'and rcx, rax'),
            (0x4209457, 'cmp rcx, rdx'), (0x420945a, 'jge 0x4209505'),
            (0x4209505, 'mov word ptr [rbx], 0xb0'),
            (0x42095a7, 'cmp word ptr [rsp + 0x20], 0x1a2'),
            (0x42095ae, 'jne 0x42095ea'), (0x42095b0, 'mov rax, qword ptr [rsp + 0x28]'),
            (0x42095b5, 'test rax, rax'), (0x42095b8, 'je 0x42096b8'),
            (0x42095c8, 'mov qword ptr [rbx + 8], rax'),
            (0x42095cc, 'mov word ptr [rbx], 0x1a2'),
            (0x42096a3, 'mov word ptr [rbx], 0xad'),
            (0x42096b8, 'mov word ptr [rbx], 0xad')]:
        require(pc in code and code[pc].mnemonic+' '+code[pc].op_str == expected, 'provider')
    writes = [(i.address, i.operands[1].imm) for i in code.values()
              if i.mnemonic == 'mov' and i.op_str.startswith('word ptr [rbx],')]
    require(writes == [(0x4209505, 176), (0x42095cc, 418), (0x42096a3, 173),
                       (0x42096b8, 173)], 'provider')
    # Reachability over normal returns, with a selected branch edge removed.
    def reaches(skip):
        todo, seen = [0x4209430], set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            op = code[pc]
            if op.mnemonic == 'ret':
                continue
            dest = []
            if op.group(capstone.CS_GRP_JUMP):
                require(op.operands[0].type == capstone.CS_OP_IMM, 'provider')
                dest.append(op.operands[0].imm)
            if op.mnemonic != 'jmp':
                dest.append(pc+op.size)
            todo.extend(d for d in dest if (pc, d) != skip)
        return 0x42095cc in seen
    require(reaches(None) and not reaches((0x42095b8, 0x42095be)) and
            not reaches((0x42095ae, 0x42095b0)), 'provider')
    return code.values()


def compare(node, body, rows):
    # Only a diagnostic suffix. No normalization in the registered comparison.
    require(len(body) == len(node) == 740, 'size')
    diffs = [i for i in range(len(body)) if node[i] != body[i]]
    tail = 0x165
    fields = [r['offset'] for r in rows if r['offset'] >= tail]
    require(fields == [0x18a, 0x196, 0x1cb, 0x1e7, 0x211, 0x219, 0x249, 0x281,
                       0x295, 0x2c1, 0x2cc], 'fields')
    ignore = {p+i for p in fields for i in range(4)}
    require(all(p < tail or p in ignore for p in diffs), 'suffix')
    return diffs, fields


def main():
    data = NODE.read_bytes()
    require(sha(data) == tier['SHA'], 'digest')
    print('RE-007 #3916 risk #115', tier['SHA'], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(['rustc', '+1.95.0', '-vV'], text=True).strip())
    print(subprocess.check_output(['readelf', '--version'], text=True).splitlines()[0])
    elf = ELFFile(io.BytesIO(data))
    text = elf.get_section_by_name('.text')
    fdes = {r['start']: r for r in tier['eh_frame_records'](data)[1]}
    slots = {r['r_offset']: r['r_addend'] for r in elf.get_section_by_name('.rela.dyn').iter_relocations()
             if r['r_info_type'] == 8 and not r['r_info_sym']}

    def read(addr, n):
        offset, = elf.address_offsets(addr, n)
        return data[offset:offset+n]

    def fde(start, end):
        require(text['sh_addr'] <= start < end <= text['sh_addr']+text['sh_size']
                and fdes[start]['end'] == end, 'FDE')
        print(hex(start), hex(end), hex(next(elf.address_offsets(start))), fdes[start])
        return read(start, end-start)

    node = fde(VA, END)
    caller = fde(0x53811a0, 0x5381546)
    require(slots[0x64e64a8] == VA, 'slot')
    xrefs = []
    for i in decode(caller, 0x53811a0):
        if i.address in (0x538141e, 0x5381496):
            xrefs.append(i.address)
            require(i.mnemonic == 'call' and i.address+i.size+i.disp == 0x64e64a8, 'xref')
        if 0x53813f9 <= i.address < 0x538143b or 0x5381474 <= i.address < 0x53814af:
            print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    require(xrefs == [0x538141e, 0x5381496], "callers")
    for site, slot, dest, label in CALLS:
        print(hex(site), hex(slot or 0), hex(dest), label, fdes[dest])
    raw = fde(0x4209430, 0x42096c9)
    print('provider', sha(raw))
    require(sha(raw) == "d5cbea422b3033677d379c6ecbd4a5417a86483ba8b3f6953a1cd0450754ea97", "provider body")
    for op in provider(raw):
        print(hex(op.address), op.bytes.hex(), (op.mnemonic+' '+op.op_str).rstrip())
    print(LIB, sha((HERE/'books.rs').read_bytes()))
    code = edges(node, slots)
    print(sha(node), 'target')
    for i in code:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    source = (HERE/'evaluate.rs').read_text()
    print(CMD, sha(source.encode()))
    rebuilt = build(source)
    require(rebuilt == build(source), 'repeat')
    body, rules, rows, values, helpers = rebuilt
    require(values[:5] == [read(a, n) for a, n in zip(LITERALS, SIZES)][:5], 'compiler constants')
    loc = LITERALS[-1]
    path = b'l1/src/clearinghouse/oracle/reference_oracle.rs'
    require(slots[loc] == 0x447094 and read(slots[loc], len(path)) == path and
            struct.unpack('<QII', read(loc+8, 16)) == (len(path), 211, 25), 'location')
    print('Location', path, read(loc, 24).hex(), 'built Location differs', values[-1].hex())
    require([struct.unpack('<d', v)[0] for v in values[2:5]] == [-1., 1e9, math.inf], 'data')
    print('literal comparison', [v.hex() for v in values])

    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    target_rules = seq['frames'](frames, VA, END-VA)
    require(fdes[VA]['lsda'] is None and target_rules == rules, 'unwind')
    require(set(helpers) == {0x35bf030, 0x4558710}, 'helpers')
    helper_hashes = {}
    for addr, (helper_body, cfi) in helpers.items():
        require(fde(addr, addr+len(helper_body)) == helper_body and fdes[addr]['lsda'] is None and
                seq['frames'](frames, addr, len(helper_body)) == cfi, 'helper raw or CFI')
        print('raw helper', hex(addr), len(helper_body), sha(helper_body), 'CFI rows', len(cfi)-1)
        helper_hashes[hex(addr)] = sha(helper_body)
    diffs, fields = compare(node, body, rows)
    print(len(body), sha(body), 'raw equal', len(body)-len(diffs), 'CFI rows', len(rules)-1)
    print('suffix fields', fields, 'raw differences', diffs)
    print(body.hex())
    for i in decode(body, 0):
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    reject, flip = tier['reject'], tier['flip']
    for site, slot, _, _ in CALLS:
        reject('calls', edges, flip(node, site-VA+(2 if slot else 1)), slots)
    for i in code:
        if i.mnemonic != 'call' and 'rip' in i.op_str:
            reject('literals', edges, flip(node, i.address-VA+i.disp_offset), slots)
    reject('extent', edges, node[:-1], slots)
    require(len(raw) == 665 and raw[0x188:0x18a] == b"\x0f\x84" and raw[0x19f:0x1a1] == b"\xa2\x01", "guard and tag")
    reject('provider', provider, flip(raw, 0x42095b8-0x4209430+1))
    reject('provider', provider, flip(raw, 0x42095cc-0x4209430+3))
    reject('size', compare, node, body[:-1], rows)
    reject('suffix', compare, node, flip(body, 0x2b2), rows)
    require(len(diffs) == 276, 'raw difference count')
    print('10 call and 6 data mutations, provider guard and tag, truncations and duration flip rejected')
    for before, after in [('diff < threshold', 'diff <= threshold'),
                          ('duration > t.limit', 'duration >= t.limit'),
                          ('tag != 418', 'tag != 417')]:
        require(source.count(before) == 1, 'control source')
        probe = build(source.replace(before, after), control=True)
        require(probe != body, 'control')
        print('negative', after, len(probe), sha(probe))
    record = dict(target_sha256=tier['SHA'], start=VA, end=END, target_body_sha256=sha(node),
                  source_length=len(body), source_body_sha256=sha(body), status='unmatched',
                  raw_equal=len(body)-len(diffs), raw_mismatch_offsets=diffs, masks=[],
                  diagnostic_suffix_rela_offsets=fields, provider_sha256=sha(raw),
                  target_calls=CALLS, target_literals=LITERALS, object_relocations=rows,
                  source_cfi=rules, target_cfi=target_rules, helper_sha256=helper_hashes)
    for name, blob in [('evaluate.bin', body), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == '__main__':
    main()
