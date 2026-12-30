#!/usr/bin/env python3
"""MIT. Static CFG/result-pointer analysis; never execute or emulate the target."""
import hashlib
import json
import platform
import struct
import sys
from pathlib import Path
import capstone as cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG, X86_REG_RBX, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from x86_115 import load_image

START, END = 0x44ae320, 0x44ae805
CALLERS = [(0x559ac10, 0x559b192, 0x559b1b4, 0x140, 0x210),
           (0x559e900, 0x559ee82, 0x559eea4, 0x100, 0x210),
           (0x2c3d6a0, 0x2c3dc21, 0x2c3dc3e, 0xb0, 0x1e0)]

def need(ok, label):
    if not ok:
        raise ValueError(label)

def decode(image, start, end, patch=None):
    raw = bytearray(image.blob[image.offset(start):image.offset(end - 1) + 1])
    if patch:
        at, value = patch
        if start <= at < end:
            raw[at-start:at-start+len(value)] = value
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    rows = list(md.disasm(bytes(raw), start))
    need(rows and sum(x.size for x in rows) == end-start, 'complete decode')
    return {x.address: x for x in rows}

def edges(rows, at):
    i = rows[at]
    if i.mnemonic == 'ret':
        return []
    if i.group(cs.CS_GRP_JUMP):
        need(i.operands[0].type == X86_OP_IMM, 'direct CFG edge')
        dest = i.operands[0].imm
        out = [dest] if i.mnemonic == 'jmp' else [dest, at+i.size]
    else:
        out = [at+i.size]
    need(all(x in rows for x in out), 'CFG stays in FDE')
    return out

def disjoint(a, b):
    return a[1] <= b[0] or b[1] <= a[0]

def ranges(mask):
    out = []
    for n in range(mask.bit_length()):
        if mask >> n & 1:
            if out and out[-1][1] == n:
                out[-1][1] += 1
            else:
                out.append([n, n+1])
    return out

def analyze(image, patch=None):
    rows = decode(image, START, END, patch)
    need((START, END) == image.exact_fde(START), 'constructor FDE')
    def ins(at, mnemonic, operands):
        i = rows[at]
        need((i.mnemonic, i.op_str) == (mnemonic, operands), f'instruction {at:#x}')
    ins(0x44ae329, 'push', 'rbx')
    ins(0x44ae334, 'mov', 'rbx, rdi')
    ins(0x44ae3a7, 'mov', 'rax, rbx')
    ins(0x44ae3b1, 'pop', 'rbx')
    ins(0x44ae7c4, 'lea', 'rdi, [rbx + 8]')
    ins(0x44ae7c8, 'lea', 'rsi, [rsp + 0xc8]')
    ins(0x44ae7d0, 'mov', 'edx, 0xb8')
    call = rows[0x44ae7d5]
    need(call.mnemonic == 'call' and call.operands[0].type == X86_OP_MEM and
         call.operands[0].mem.base == X86_REG_RIP and
         call.address+call.size+call.operands[0].mem.disp == 0x64df508, 'memcpy slot')
    todo = [(START, 0, None)]
    seen, reachable, writes, uses, results = set(), set(), {}, {}, set()
    while todo:
        at, mask, tag = todo.pop()
        if (at, mask, tag) in seen:
            continue
        seen.add((at, mask, tag))
        reachable.add(at)
        i = rows[at]
        reads, changed = i.regs_access()
        if X86_REG_RBX in changed:
            need(at in (0x44ae334, 0x44ae3b1), 'output register preserved')
        if X86_REG_RBX in reads:
            uses[at] = i.op_str
            mem = [o for o in i.operands if o.type == X86_OP_MEM and o.mem.base == X86_REG_RBX]
            if mem and i.mnemonic != 'lea':
                need(len(mem) == 1 and i.mnemonic in ('mov', 'movups') and
                     i.operands[0].type == X86_OP_MEM and
                     i.operands[1].type in (X86_OP_REG, X86_OP_IMM) and not mem[0].mem.index, f'only fixed output stores {at:#x} {i.mnemonic} {i.op_str} access={mem[0].access}')
                o = mem[0]
                lo, hi = o.mem.disp, o.mem.disp + o.size
                need(0 <= lo < hi <= 0x80, 'direct result extent')
                writes[at] = [lo, hi]
                mask |= ((1 << (hi-lo))-1) << lo
                if lo == 0:
                    need(i.operands[1].type == X86_OP_IMM, 'constant result tag')
                    tag = i.operands[1].imm
            else:
                need(at in (0x44ae329, 0x44ae3a7, 0x44ae7c4), 'no other output-pointer escape')
        # No other caller-frame destination is formed from the output pointer.
        if at == 0x44ae7d5:
            mask |= ((1 << 0xb8)-1) << 8
        if i.mnemonic == 'ret':
            need(tag in (0, 1), 'normal return tag')
            results.add((tag, mask))
        for nxt in edges(rows, at):
            todo.append((nxt, mask, tag))
    expected = {(0, (1 << 0xc0)-1),
                (1, 0xff | (3 << 16)),
                (1, 0xff | (3 << 16) | (0xff << 24)),
                (1, 0xff | (3 << 16) | (0xff << 40)),
                (1, 0xff | (((1 << 112)-1) << 16))}
    need(results == expected, 'five complete normal-return write footprints')
    # The result address is computed before two stack pushes at each call.
    callers = []
    for start, setup, site, offset, key in CALLERS:
        a, b = image.exact_fde(start)
        body = decode(image, a, b, patch)
        i = body[setup]
        need((i.mnemonic, i.op_str) == ('lea', f'rdi, [rsp + {offset:#x}]'), 'caller result base')
        seq = [v for at,v in body.items() if setup < at < site]
        need(not any(i.reg_name(r) in ('rdi','edi','di','dil') for i in seq for r in i.regs_access()[1]), 'caller rdi retained')
        need([i.mnemonic for i in seq if i.mnemonic == 'push'] == ['push','push'], 'two stack arguments')
        c = body[site]
        need(c.mnemonic == 'call' and c.operands[0].type == X86_OP_MEM and
             c.operands[0].mem.base == X86_REG_RIP and
             c.address+c.size+c.operands[0].mem.disp == 0x64e7b90, 'constructor call slot')
        need(disjoint((offset, offset+0xc0), (key, key+20)), 'result does not overlap retained creator')
        keysites = {0x559ac10:(0x559acb1,0x559acbb), 0x559e900:(0x559e9a1,0x559e9ab),
                    0x2c3d6a0:(0x2c3d744,0x2c3d74e)}[start]
        for at, want in zip(keysites, [('mov', f'dword ptr [rsp + {key+16:#x}], edx'),
                                     ('movaps', f'xmmword ptr [rsp + {key:#x}], xmm0')]):
            need((body[at].mnemonic,body[at].op_str) == want, 'retained identity stores')
        callers.append(dict(fde=[hex(a),hex(b)], setup=hex(setup), call=hex(site),
                            result=[hex(offset),hex(offset+0xc0)],
                            retained_creator=[hex(key),hex(key+20)], gap=key-offset-0xc0,
                            witnesses=[dict(va=hex(at), bytes=body[at].bytes.hex(),
                                            instruction=body[at].mnemonic+' '+body[at].op_str)
                                       for at in (*keysites,setup,site)]))
    return dict(fde=[hex(START),hex(END)], decoded_instructions=len(rows),
                normal_cfg_instructions=len(reachable),
                cfg_branches=[dict(va=hex(at), bytes=rows[at].bytes.hex(),
                                   instruction=rows[at].mnemonic+' '+rows[at].op_str,
                                   successors=[hex(x) for x in edges(rows, at)])
                              for at in sorted(reachable) if rows[at].group(cs.CS_GRP_JUMP)],
                normal_calls=[dict(va=hex(at), instruction=rows[at].mnemonic+' '+rows[at].op_str)
                              for at in sorted(reachable) if rows[at].mnemonic == 'call'],
                copy_witness=[dict(va=hex(at), bytes=i.bytes.hex(), instruction=i.mnemonic+' '+i.op_str)
                              for at,i in rows.items() if 0x44ae7c4 <= at <= 0x44ae7db],
                result_stores=[dict(va=hex(at), interval=w, bytes=rows[at].bytes.hex(),
                                    instruction=rows[at].mnemonic+' '+rows[at].op_str)
                               for at,w in sorted(writes.items())],
                result_pointer_uses=[dict(va=hex(at), operands=op) for at,op in sorted(uses.items())],
                normal_return_footprints=[dict(tag=t, intervals=ranges(m)) for t,m in sorted(results)],
                callers=callers)

def relocations(image):
    # Inspect original ELF relocations and dynamic-symbol identity, without resolving libraries.
    sec = image.named
    raw = image.blob
    out = {}
    s = sec['.rela.dyn']
    for off in range(s['offset'], s['offset']+s['size'], 24):
        addr, info, addend = struct.unpack_from('<QQq', raw, off)
        if addr not in (0x64df508, 0x64e7b90):
            continue
        if addr == 0x64e7b90:
            need(info == 8 and addend == START, 'constructor relative relocation')
            out[hex(addr)] = dict(type=8, addend=hex(addend))
        else:
            need(info & 0xffffffff == 6, 'memcpy GLOB_DAT relocation')
            sym = sec['.dynsym']['offset'] + (info >> 32)*24
            nameoff = struct.unpack_from('<I', raw, sym)[0]
            pos = sec['.dynstr']['offset']+nameoff
            name = raw[pos:raw.index(b'\0',pos)].decode()
            need(name == 'memcpy', 'memcpy imported symbol')
            out[hex(addr)] = dict(type=6, symbol=name)
    need(len(out) == 2, 'both relocation slots')
    return out

def main():
    image = load_image()
    result = analyze(image)
    result['relocations'] = relocations(image)
    controls = [
        ('output register', 0x44ae336, b'\xf3'),
        ('error payload extent', 0x44ae62c, b'\x78'),
        ('copy destination', 0x44ae7c7, b'\x10'),
        ('copy length', 0x44ae7d1, b'\xc9'),
        ('copy slot', 0x44ae7d7, b'\x35'),
        ('inner A output base', 0x559b196, b'\x60'),
        ('inner B output base', 0x559ee86, b'\x60'),
        ('direct output base', 0x2c3dc25, b'\xf0'),
        ('constructor slot', 0x559b1b6, b'\xde'),
        ('error field moved into padding', 0x44ae365, b'\x08'),
        ('retained creator moved', 0x559acbf, b'\x00'),
    ]
    caught = []
    for label, at, data in controls:
        need(image.blob[image.offset(at):image.offset(at)+len(data)] != data, 'control changes bytes')
        try:
            analyze(image, (at,data))
        except ValueError as e:
            caught.append(dict(control=label, va=hex(at), rejected_by=str(e)))
        else:
            raise ValueError('control escaped: '+label)
    # Half-open bounds: copy length 0xc8 touches the creator boundary; 0xc9 crosses it.
    for _,_,_,offset,key in CALLERS:
        need(disjoint((offset,key),(key,key+20)), 'adjacent boundary accepted')
        need(not disjoint((offset,key+1),(key,key+20)), 'one-byte overlap rejected')
    result['controls'] = caught
    result['target_sha256'] = hashlib.sha256(image.blob).hexdigest()
    result['parser_sha256'] = {name:hashlib.sha256((ROOT/'tools'/name).read_bytes()).hexdigest()
                               for name in ('x86_115.py','elf_index.py','fde_extents.py')}
    result['constructor_sha256'] = hashlib.sha256(image.blob[image.offset(START):image.offset(END)]).hexdigest()
    result['tools'] = dict(python=platform.python_version(), capstone=cs.__version__)
    text = json.dumps(result, indent=2)+'\n'
    if '--write' in sys.argv:
        (HERE/'observations.json').write_text(text, encoding="utf-8")
    else:
        saved = json.loads((HERE/'observations.json').read_text(encoding="utf-8"))
        saved.pop('tools'); comparable = dict(result); comparable.pop('tools')
        need(saved == comparable, 'saved observations reproduce')
    print(f'PASS: {len(result["result_stores"])} stores; 5 CFG footprints; 3 caller bounds; 2 relocations; {len(caught)} byte controls; 6 interval boundary controls')
    print('Static only. Complete target/callee identity, authorization and transaction rollback not established.')

if __name__ == '__main__':
    main()
