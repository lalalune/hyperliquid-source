"""#3912. Tie ggg to the three exchange methods and their shared destination."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'RE-010-i3912-vote-oracle-maps-115'))
from paths import (EXECUTORS, SHA, call, capstone, check_lookup, close, decode, entry,
                   hashlib, require, rip, sequence)


def main():
    node = close.Node()
    require(hashlib.sha256(node.data).hexdigest() == SHA, 'target')
    print(SHA, 'Capstone', capstone.__version__)
    check_lookup(node)
    names = decode(node, 0x28ebdf0, 0x28eef51)
    start = entry(node, rip(names[0x28ebe15]), 120)
    sequence(names, start, 'add r14, 8')
    key = rip(names[start+11])
    require(node.body(key, key+3) == b'ggg', 'vote name')
    sequence(names, start+29, 'mov r8d, 0x64', 'push r14', 'push 3', 'call 0x2620050')
    print('ggg', hex(key), 'word 120 writer arm', hex(start))
    for layout, target in zip(EXECUTORS, [0x2bf9e20, 0x54de500, 0x54dda00]):
        lo, hi, jt, owner, _, base, success = layout
        ins = decode(node, lo, hi)
        arm = entry(node, jt, 120)
        slot = ins[arm+12].disp - 16
        at = sequence(ins, arm, 'movdqu xmm0, xmmword ptr [r15 + 8]',
                      'movupd xmm1, xmmword ptr [r15 + 0x18]',
                      f'movapd xmmword ptr [rsp + {slot+16:#x}], xmm1',
                      f'movdqa xmmword ptr [rsp + {slot:#x}], xmm0',
                      'lea rdi, [rsp + 0x20]', f'lea rdx, [rsp + {slot:#x}]',
                      f'mov rsi, {owner}', f'call {target:#x}', 'cmp word ptr [rsp + 0x20], 0x1a2')
        require(ins[at].mnemonic == 'jne', 'failure edge')
        sequence(ins, at+ins[at].size, f'jmp {success:#x}')
        body = decode(node, target, target+2801)
        sequence(body, target+0x28, f'mov r12, qword ptr [rsi + {base+8:#x}]')
        for off, dest in [(0x2ea, 0x421a8b0), (0x335, 0x4308890), (0x4d5, 0x3c49e70)]:
            call(node, body[target+off], dest)
        sequence(body, target+0x920, 'add r12, 0x148', 'lea rsi, [rsp + 0x20]',
                 'mov rdi, r12', 'call 0x38bbd70', 'mov word ptr [rbx], 0x1a2')
        print(hex(lo), 'arm', hex(arm), 'callee', hex(target), 'main', hex(base+8))
    merge = decode(node, 0x38bbd70, 0x38bbffc)
    sequence(merge, 0x38bbde4, 'add rbx, 0x110')
    oracle = decode(node, 0x5180a30, 0x5180dae)
    sequence(oracle, 0x5180c99, 'lea rdx, [r14 + 0x110]', 'lea rdi, [rsp + 8]',
             'mov rsi, r15', 'call 0x520cb30')
    field = decode(node, 0x520cb30, node.ends[0x520cb30])
    name = rip(field[0x520cb4e])
    sequence(field, 0x520cb55, 'mov edx, 4')
    require(node.body(name, name+4) == b'psro', 'field')
    print('merge 0x38bbd70 oracle+0x110 psro', hex(name))


if __name__ == '__main__':
    main()
