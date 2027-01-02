# SPDX-License-Identifier: MIT
"""Offline RE-004 #3928 prediction. Run from repository root."""
import hashlib
import io
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
import elftools
from elftools.elf.elffile import ELFFile

ROOT = Path('research/work-items/RE-001-node115-staking-link-confirm')
VA = 0x469fe90
REQUEST = 0x469fa60
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def fields(body):
    # Decode the retained unplaced object without importing its destination census.
    out = []
    for i in md.disasm(body, 0):
        if i.mnemonic == 'call' and i.bytes[0] == 0xe8:
            out.append((i.address + i.imm_offset, 4))
        elif any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            out.append((i.address + i.disp_offset, 2 if i.mnemonic == 'movups' else 9))
    need(i.address + i.size == len(body) and len(out) == 16, 'decode')
    need(all(body[x:x+4] == bytes(4) for x, _ in out), 'not unplaced')
    return out


def build():
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)
        for p in sorted((ROOT / 'harness').glob('*.rs')):
            (d / p.name).write_bytes(p.read_bytes())
        # Keep the original allocator declaration, without linking a driver or std.
        with (d / 'l1.rs').open('a') as f:
            f.write((d / 'driver.rs').read_text().split('fn main()', 1)[0])
        subprocess.run(['rustc', '+1.95.0', '--edition=2024', '--target',
                        'x86_64-unknown-linux-gnu', '-Copt-level=3', '-Coverflow-checks=yes',
                        '-Awarnings', '-Ccodegen-units=16', '--crate-type=lib', '--emit=obj',
                        'l1.rs'], cwd=d, env=dict(os.environ, TMPDIR=str(d)), check=True)
        return [p.read_bytes() for p in sorted(d.glob('*.o'))]


def functions(objects):
    result = {}
    for blob in objects:
        e = ELFFile(io.BytesIO(blob))
        syms = e.get_section_by_name('.symtab')
        for s in syms.iter_symbols():
            if s['st_info']['type'] != 'STT_FUNC' or not s['st_size']:
                continue
            if not any(x in s.name for x in ('LinkTracker7confirm', 'binary_search_by', '6insert17')):
                continue
            sec = e.get_section(s['st_shndx'])
            need(s['st_value'] == 0 and s['st_size'] == sec.data_size, 'function extent')
            rels = []
            for r in e.get_section_by_name('.rela' + sec.name).iter_relocations():
                y = syms.get_symbol(r['r_info_sym'])
                literal = None
                if r['r_info_type'] == 2 and isinstance(y['st_shndx'], int):
                    data = e.get_section(y['st_shndx'])
                    if data.name.startswith('.rodata.'):
                        need(y['st_value'] == 0, 'literal offset')
                        literal = data.data()
                rels.append((r['r_offset'], r['r_info_type'], r['r_addend'], y.name, literal))
            need(s.name not in result, 'duplicate symbol')
            result[s.name] = sec.data(), sorted(rels)
    return result


def matches(text, code, rels):
    # Exhaustive contiguous search including unaligned starts. Skip only ELF rel32 fields.
    spans = []
    last = 0
    for off, kind, *_ in rels:
        need(kind in (2, 4, 9) and last <= off <= len(code)-4, 'helper relocation')
        spans.append((last, off))
        last = off + 4
    spans.append((last, len(code)))
    prefix = code[:spans[0][1]]
    need(prefix, 'empty prefix')
    at = -1
    while (at := text.find(prefix, at+1)) >= 0:
        if at + len(code) <= len(text) and all(text[at+a:at+b] == code[a:b] for a, b in spans):
            yield at


def unique(seq):
    hits = list(seq)
    need(len(hits) == 1, 'nonunique helper')
    return hits[0]


def anchors(request):
    # The last two errors each copy 43 bytes in three overlapping 16-byte moves.
    for site in (0x469fc47, 0x469fdb3):
        mov = next(md.disasm(request[site-REQUEST:], site, 1))
        need(mov.mnemonic == 'mov' and mov.op_str == 'edi, 0x2b', 'allocation length')
    loads = [i.address+i.size+i.disp for i in md.disasm(request, REQUEST)
             if i.mnemonic == 'movups' and i.operands[1].type == X86_OP_MEM
             and i.operands[1].mem.base == X86_REG_RIP]
    need(len(loads) == 8, 'request loads')
    trading, staking = loads[4], loads[7]
    need(loads[2:] == [base+j for base in (trading, staking) for j in (27, 16, 0)]
         and staking+43 == trading, 'request grouping')
    return {43: staking, 45: trading+43}


def predict(obj, slots, text, base, ro, rbase):
    caller, rels = next(v for k, v in obj.items() if 'LinkTracker7confirm' in k)
    print('local caller', len(caller), 'bytes, length delta', len(caller)-1114)
    # Only project the ordered PC32/PLT32 operands. No instruction edits.
    direct = [r for r in rels if r[1] in (2, 4)]
    request = text[REQUEST-base:0x469fe8d-base]
    data = anchors(request)
    print('request bases', hex(data[43]), hex(data[45]-43), 'next', hex(data[45]))
    request[0x469fde2-REQUEST+3] ^= 1
    try:
        anchors(request)
    except ValueError as err:
        need(str(err) == 'request grouping', 'wrong rejection')
        print('shifted request anchor rejected')
    else:
        raise ValueError('accepted shifted request anchor')
    need(ro[data[43]-rbase+43:data[45]-rbase] == b'Trading user already has a link established',
         'trading anchor')
    symbols = {}
    result = {}
    for (off, kind), (_, typ, add, name, literal) in zip(
            [s for s in slots if s[1] != 9], direct, strict=True):
        need(kind == typ, 'relocation order')
        if kind == 2:
            addr = data[len(literal)]
            need(ro[addr-rbase:addr-rbase+len(literal)] == literal, 'literal')
            need(0 <= add+4 <= len(literal)-16, 'load range')
        else:
            if name not in symbols:
                code, rs = obj[name]
                pos = unique(matches(text, code, rs))
                symbols[name] = base + pos
                print(name, hex(base+pos), len(code), 'bytes, mask', [r[0] for r in rs])
                try:
                    unique(matches(code+code, code, rs))
                except ValueError as err:
                    need(str(err) == 'nonunique helper', 'wrong rejection')
                else:
                    raise ValueError('accepted duplicate')
                need(not list(matches(bytes([code[0]^1])+code[1:], code, rs)), 'mutation control')
            addr = symbols[name]
        result[off] = struct.pack('<i', addr + add - (VA+off))
    need(len(symbols) == 2 and len(result) == 10, 'scope')
    return result


def main():
    node = Path('artifacts/node/115/hl-node').read_bytes()
    need(hashlib.sha256(node).hexdigest() == SHA, 'digest')
    fde = 0xef378c
    size, back, delta, extent = struct.unpack_from('<IIiI', node, fde)
    need((size, fde+4-back, fde+8+delta, extent) == (76, 13266648, VA, 1114), 'FDE')
    elf = ELFFile(io.BytesIO(node))
    t, ro = (elf.get_section_by_name(n) for n in ('.text', '.rodata'))
    base = t['sh_addr']
    text = bytearray(t.data())
    raw = (ROOT / 'bodies.bin').read_bytes()
    need(hashlib.sha256(raw).hexdigest() ==
         '2676ffbd55e329cdef03d4482914d9386897c068978d54433ddb9f2396928390', 'baseline')
    slots = fields(raw)
    a = VA-base
    target = bytes(text[a:a+len(raw)])
    text[a:a+len(raw)] = bytes(len(raw))
    print('node115', SHA, 'capstone', cs.__version__, 'pyelftools', elftools.__version__)
    print('unplaced', len(raw), 'equal', sum(x == y for x, y in zip(raw, target)))
    print('fields', slots)
    masked = {i+j for i, _ in slots for j in range(4)}
    need(all(x == y or i in masked for i, (x,y) in enumerate(zip(raw, target))), 'nonfield')
    if sys.argv[1:] == ['baseline']:
        return
    print(subprocess.check_output(['rustc', '+1.95.0', '-V'], text=True).strip())
    blobs = build()
    need(blobs == build(), 'repeat build')
    print('identical objects', len(blobs))
    result = predict(functions(blobs), slots, text, base, ro.data(), ro['sh_addr'])
    placed = bytearray(raw)
    for off, val in result.items():
        dest = VA + off + 4 + int.from_bytes(val, 'little', signed=True)
        print(hex(off), hex(dest), val.hex(), target[off:off+4].hex())
        need(val == target[off:off+4], 'prediction')
        placed[off:off+4] = val
    left = {i+j for i,k in slots if k == 9 for j in range(4)}
    def equal(candidate):
        return all(x == y or i in left for i,(x,y) in enumerate(zip(placed,candidate, strict=True)))
    need(equal(target), 'placement')
    for off in result:
        bad = bytearray(target)
        bad[off] ^= 1
        need(not equal(bad), 'corrupt field')
    print('predicted 40/40 bytes, equal outside six GOT fields', len(raw)-len(left),
          'raw equal', sum(x == y for x,y in zip(placed,target)))
    print('controls: 2 duplicate pairs detected, 2 altered helpers unmatched, 10 changed fields rejected')


if __name__ == '__main__':
    main()
