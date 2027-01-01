"""#3916: oracle price-deviation comparison with margin floor, static #115."""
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
VA, END = 0x366e7a0, 0x366ebd1
CMD = ('rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes '
       '-Ccodegen-units=256 -Csave-temps -Clinker=true evaluate.rs')
CALLS = [
    (0x366e7fc, 0x64e8cc0, 0x4209a50, 'config'),
    (0x366e88b, 0x64e6dc0, 0x3c43150, 'resolve'),
    (0x366e911, None, 0x36dae30, 'discard'),
    (0x366ea2c, None, 0x35bf030, 'search_tree'),
    (0x366ea51, None, 0x4558710, 'binary_search_by'),
    (0x366eb77, None, 0x3ce7650, 'clear'),
    (0x366eba7, None, 0x433d930, 'update'),
]
LITERALS = [0x459608, 0x459038, 0x459608, 0x4592b0, 0x451210, 0x450170, 0x458dc8]
SIZES = [8, 8, 8, 8, 8, 16, 8]


def build(src, control=False):
    with tempfile.TemporaryDirectory(dir='work') as tmp:
        root = Path(tmp)
        (root/'evaluate.rs').write_text(src)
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
        require(len(calls) == 7 and len(literals) == 7, 'reference count')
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


def boundaries(data):
    three, bad, _, one, _, _, minus = [struct.unpack_from('<d', x)[0] for x in data]
    require((three, bad, one, minus) == (3., 0.05, 1., -1.), 'constants')
    tags, biases = struct.unpack('<II', data[4]), struct.unpack('<dd', data[5])

    def unsigned(n):
        parts = [struct.unpack('<d', struct.pack('<II', (n >> (32*i)) & 0xffffffff, tag))[0]
                 - biases[i] for i, tag in enumerate(tags)]
        return sum(parts)

    # The MUL high half, shift and subtraction produce a local index.
    for value in (0, 1, 9999, 10000, 10001, 2**63, 2**64-1):
        index = value - ((value * 0x346dc5d63886594b) >> 75) * 10000
        require(index == value % 10000 and unsigned(value) == float(value), 'conversion')
        print(value, index, unsigned(value).hex())
    for floor, policy, a, b, clear in [
            (0., math.nan, 100, 100, False), (bad, math.nan, 100, 104, True),
            (bad, 0., 100, 105, False), (one/three, 0., 125, 100, True),
            (one/4, 0., 100, 125, False), (one/4, math.nextafter(.25, math.inf), 100, 125, True),
            (one/4, 1., 0, 100, False), (one/4, 1., 100, 0, False),
            (0., 0., 2**53, 2**53+1, False), (bad, 0., 2**64-1, 2**64-2, True)]:
        limit = floor if math.isnan(policy) else max(floor, policy)
        dev = unsigned(max(a, b))/unsigned(min(a, b))+minus if min(a, b) else None
        require((dev is not None and limit > dev) == clear, 'boundary')
        print(floor, policy, a, b, dev, clear)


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
    caller = fde(0x38bb870, 0x38bbd6c)
    ins = {i.address: i for i in decode(caller, 0x38bb870)}
    call = ins[0x38bbbae]
    require(call.mnemonic == 'call' and call.operands[0].imm == VA and
            ins[0x38bbbb3].bytes.hex() == '3c02', 'caller')
    for pc, i in ins.items():
        if 0x38bbb61 <= pc < 0x38bbbd0:
            print(hex(pc), i.bytes.hex(), i.mnemonic, i.op_str)
    for site, slot, dest, label in CALLS:
        print(hex(site), hex(slot or 0), hex(dest), label, fdes[dest])
    # Constrain the final call ABI using only its argument and result sites.
    update = fde(0x433d930, 0x433da51)
    ops = {i.address: i for i in decode(update, 0x433d930)}
    for pc, expected in [(0x433d93e, 'mov r14, r9'), (0x433d941, 'mov rbx, r8'),
                         (0x433da28, 'movabs rax, 0x9184e72a001'), (0x433da32, 'cmp r14, rax'),
                         (0x433da35, 'setl cl'), (0x433da38, 'and cl, bl'),
                         (0x433da3a, 'mov al, 2'), (0x433da3c, 'sub al, cl')]:
        op = ops[pc]
        require(op.mnemonic+' '+op.op_str == expected, 'update ABI')
        print(hex(pc), op.bytes.hex(), expected)
    code = edges(node, slots)
    print(sha(node), 'target')
    for i in code:
        print(hex(i.address), i.bytes.hex(), (i.mnemonic+' '+i.op_str).rstrip())
    source = (HERE/'evaluate.rs').read_text()
    print(CMD, sha(source.encode()))
    rebuilt = build(source)
    require(rebuilt == build(source), 'repeat')
    body, rules, rows, values, helpers = rebuilt
    require(values == [read(a, n) for a, n in zip(LITERALS, SIZES)], 'compiler constants')
    print('literal comparison', [v.hex() for v in values])
    boundaries(values)
    frames = subprocess.check_output(['readelf', '-wF', NODE], text=True)
    target_rules = seq['frames'](frames, VA, END-VA)
    require(fdes[VA]['lsda'] is None and target_rules != rules, 'unwind gap')
    require(set(helpers) == {0x35bf030, 0x4558710}, 'helpers')
    helper_hashes = {}
    for addr, (raw, cfi) in helpers.items():
        require(fde(addr, addr+len(raw)) == raw and fdes[addr]['lsda'] is None and
                seq['frames'](frames, addr, len(raw)) == cfi, 'helper raw or CFI')
        print('raw helper', hex(addr), len(raw), sha(raw), 'CFI rows', len(cfi)-1)
        helper_hashes[hex(addr)] = sha(raw)
    require(len(body) != len(node), 'expected unmatched')
    print(len(body), sha(body), 'source, extent mismatch', len(node))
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
    print('7 callee and 7 literal changes plus truncation rejected')
    variant = build(source.replace('diff < threshold', 'diff <= threshold'), control=True)
    def strict(blob):
        decoded = list(decode(blob, 0))
        conditional, = (decoded[n+1] for n, ins in enumerate(decoded) if ins.mnemonic == 'ucomisd')
        require(conditional.mnemonic == 'jbe', 'strict')
        return conditional.address, conditional.operands[0].imm

    for blob in [node, body]:
        at, branch = strict(blob)
        # The fallthrough calls clear. The branch target calls update.
        calls = [i.address for i in decode(blob, 0) if i.mnemonic == 'call']
        require(at < calls[-2] < branch < calls[-1], 'comparison paths')
        print('strict comparison', hex(at), hex(calls[-2]), hex(branch), hex(calls[-1]))
        for marker in ('48ba4b598638d6c56d34', '4869d210270000', '0fb64018', '488b4030',
                       'f20fc2c303', 'f20f5ee2', '660f2ec4'):
            require(sum(i.bytes.hex() == marker for i in decode(blob, 0)) == 1, 'arithmetic')
    reject('strict', strict, variant)
    reject('strict', strict, flip(node, 0x366eb61-VA))
    print('inclusive variant', len(variant), sha(variant))
    record = dict(target_sha256=tier['SHA'], start=VA, end=END, target_body_sha256=sha(node),
                  source_length=len(body), source_body_sha256=sha(body), status='extent-mismatch',
                  target_calls=CALLS, target_literals=LITERALS, object_relocations=rows,
                  source_cfi=rules, target_cfi=target_rules, helper_sha256=helper_hashes)
    for name, blob in [('evaluate.bin', body), ('records.json', (json.dumps(record, indent=2, sort_keys=True)+'\n').encode())]:
        if '--write' in sys.argv:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes() == blob, name)
        print(name, sha(blob))


if __name__ == '__main__':
    main()
