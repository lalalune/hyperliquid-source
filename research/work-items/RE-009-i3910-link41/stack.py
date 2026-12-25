#!/usr/bin/env python3
"""Post-comparison consistency only. No decisions from this script enter the placements."""
from argparse import ArgumentParser
import json
from pathlib import Path
import sys

import capstone as cs

here = Path(__file__).resolve().parent
parser = ArgumentParser(description=__doc__)
parser.add_argument('--root', type=Path, default=here.parents[2])
root = parser.parse_args().root.resolve()
sys.path.insert(0, str(root/'tools'))
from inputs import HEADER, SERIAL, compiler, frame, sha
from unwind_compare_115 import load_target, require, uleb

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True


def code_events(instructions):
    # Both compiler bodies use a stack pointer frame and a single return,
    # followed by a non-fallthrough block with the original stack depth.
    dwarf = {'rbx':3, 'rbp':6, 'r12':12, 'r13':13, 'r14':14, 'r15':15}
    saves, changes, stack = {}, {}, []
    offset, peak, resume = 8, 8, None
    for i in instructions:
        end = i.address+i.size
        if i.mnemonic == 'push':
            require(i.op_str in dwarf and i.op_str not in stack, 'saved register')
            stack.append(i.op_str)
            offset += 8
            saves[dwarf[i.op_str]] = offset
        elif i.mnemonic == 'pop':
            require(i.op_str == stack.pop(), 'pop in reverse order')
            offset -= 8
        elif i.mnemonic in ('add','sub') and i.op_str.startswith('rsp, '):
            offset += i.operands[1].imm * (1 if i.mnemonic == 'sub' else -1)
            if i.mnemonic == 'sub':
                save_at = end
        elif i.mnemonic == 'ret':
            require(resume is None and offset == 8 and not stack, 'single balanced return')
            offset, resume = peak, end
        else:
            require(i.mnemonic == 'call' or cs.x86.X86_REG_RSP not in i.regs_access()[1],
                    'unhandled stack change')
            continue
        peak = max(peak,offset)
        changes[end] = offset
    require(resume is not None and resume < end and peak == offset, 'trailing block')
    return changes, {(save_at,r):v for r,v in saves.items()}, resume


def frame_events(data, cleanup):
    # Restricted to the observed DW_CFA instructions. Under both compiler
    # CIEs code alignment is one and data alignment is minus eight.
    aug = 4 if cleanup else 0
    require(data[0] == aug and data[1:1+aug] == bytes(aug), 'augmentation')
    pos, pc, changes, saves = 1+aug, 0, {}, {}
    while pos < len(data):
        instruction = data[pos]
        pos += 1
        if instruction == 0:
            require(not any(data[pos:]), 'trailing padding')
            break
        if 64 <= instruction < 128:
            pc += instruction-64
        elif instruction in (2,3,4):
            width = 1 << (instruction-2)
            require(pos+width <= len(data), 'DW_CFA_advance_loc')
            pc += int.from_bytes(data[pos:pos+width], 'little')
            pos += width
        elif instruction == 14:
            require(pc not in changes, 'duplicate CFA event')
            changes[pc], pos = uleb(data,pos,len(data))
        elif 128 <= instruction < 192:
            reg = instruction-128
            require((pc,reg) not in saves, 'duplicate save')
            scale, pos = uleb(data,pos,len(data))
            saves[pc,reg] = scale*8
        else:
            raise ValueError('unexpected DW_CFA opcode')
    return changes,saves


def check_events(observed, wanted):
    require(observed == wanted, 'CFA transitions and saved registers')


def check_sites(sites, expected):
    require(sites == expected, 'cleanup call-site boundaries and handlers')


def reject(tag, test, reason):
    try:
        test()
    except ValueError as exc:
        require(str(exc) == reason, 'unexpected rejection')
        print('REJECT', tag, str(exc))
        return
    raise ValueError('accepted '+tag)


t = load_target()
inputs = compiler(root)
records = json.loads((here/'comparison.json').read_bytes())
require(records['target_sha256'] == sha(t.data), 'artifact digest')
print('node #115', records['target_sha256'])
for a, witness in [(HEADER,'print'),(SERIAL,'guard')]:
    reference = json.loads((here/'probe.json').read_bytes())['std']['records'][witness]['frame']
    b = bytes.fromhex(inputs[a]['raw'])
    ops = list(md.disasm(b,0))
    require(ops[-1].address+ops[-1].size == len(b), 'compiler decode')
    f = frame(t,a)
    record, = [r for r in records['records'] if r['start']==a]
    require(record['frame']==dict(fde=hex(t.frame(a)['fde']), **f), 'measured unwind record')
    require((f['cie'],f['personality'])==(reference['cie'],reference['personality']),
            'compiler common CIE class')
    changes,saves,resume = code_events(ops)
    decoded = frame_events(bytes.fromhex(f['cfa']),a==HEADER)
    check_events(decoded,(changes,saves))
    print('PASS',hex(a),witness,'CIE',f['personality'],'CFA',changes,'saves',saves)
    reject('changed tail depth',lambda:check_events(decoded,(changes|{resume:8},saves)),
           'CFA transitions and saved registers')
    reject('lost saved register',lambda:check_events(decoded,(changes,dict(list(saves.items())[1:]))),
           'CFA transitions and saved registers')
    raw = t.frame(a)
    if a==SERIAL:
        require(raw['sites'] is None and raw['lsda'] is None and ops[-1].mnemonic=='jmp'
                and ops[-1].operands[0].imm < resume, 'trailing block and no cleanup table')
        print('PASS serializer tail returns to',ops[-1].operands[0].imm,'without LSDA')
        continue
    # LEA of the encoder table and LEA of the panic Location each precede
    # a call. The instruction after the single RET starts the cleanup block.
    references = {i.address+i.disp_offset:i for i in ops if i.disp_offset}
    start,panic = (references[k].address for k in (50,260))
    ends = [references[k].address+references[k].size for k in (64,266)]
    require(all(references[k].mnemonic=='lea' for k in (50,260)) and
            all(references[k].mnemonic=='call' for k in (64,266)) and
            not raw['types'] and not raw['filters'], 'cleanup-only invokes')
    e,p = ends
    expected = [(start,e-start,resume,0),(e,panic-e,0,0),
                (panic,p-panic,resume,0),(p,len(b)-p,0,0)]
    check_sites(raw['sites'],expected)
    print('PASS header cleanup',expected)
    reject('moved landing pad',lambda:check_sites(raw['sites'],[(start,e-start,resume+1,0)]+expected[1:]),
           'cleanup call-site boundaries and handlers')
