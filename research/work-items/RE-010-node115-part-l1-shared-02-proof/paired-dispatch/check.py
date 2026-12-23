"""Verify the paired joins and direct receiver calls against the offline ELF."""
import hashlib
from pathlib import Path
import runpy
import struct
import capstone
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parents[1]
prev = runpy.run_path(str(root/'record-selector/trace.py'))
parent = prev['prior']
# join, receiver call, receiver, companion, presence
sites = [
    (0x23e94ad,0x23e9520,0x22f09c0,'al','r15b'),
    (0x23eaf68,0x23eb023,0x276d4d0,'bpl','r12b'),
    (0x58fb8dc,0x58fb94e,0x5b03040,'al','bl'),
    (0x58fd501,0x58fd5bc,0x5b02270,'r12b','r14b'),
    (0x58ff1dc,0x58ff24e,0x5b03040,'al','bl'),
    (0x5900e01,0x5900ebc,0x5b02270,'r12b','r14b'),
]
bounds = [(0x10efb0c,0x22f09c0,0x22f14d5),(0x1137ae4,0x276d4d0,0x276dff9),
          (0x13b2c94,0x5b03040,0x5b03a01),(0x13b2c3c,0x5b02270,0x5b0303c),
          (0x12a7bd0,0x44e0810,0x44e0b5a)]


def verify(row, site, body, log):
    _, start, _, _, state, _, mode, buf, dest = row
    pc, call, target, flag, presence = site
    ins, at = prev['trace'](row, body, False)
    assert at[pc][state] == 'state'
    # Bind join to the loaded arm checked by the parent.
    before = [i for a,i in ins.items() if a < pc]
    assert before[-2].op_str == presence+', 1' and before[-1].mnemonic == 'xor'
    assert [i.address for i in ins.values() if i.mnemonic=='call' and i.op_str==hex(target)] == [call]
    edits = []
    def take(expected, corrupt=None):
        nonlocal pc
        i = ins[pc]
        actual = i.mnemonic+' '+i.op_str
        assert actual == expected, (hex(pc), actual, expected)
        if log:
            print(hex(pc), i.bytes.hex(), actual)
        if corrupt:
            edits.append(pc+getattr(i,corrupt+'_offset'))
        pc += i.size

    indexed = flag != 'al'
    tmp, r, e = ('rcx','rax','eax') if indexed else ('rdx','rcx','ecx')
    take(f'lea {tmp}, [{state} + 0x60]')
    take(f'mov {e}, dword ptr [{tmp} + 8]')
    take(f'mov dword ptr [rsp + {dest-8:#x}], {e}')
    take(f'mov {r}, qword ptr [{tmp}]')
    take(f'mov qword ptr [rsp + {dest-16:#x}], {r}')
    if indexed:
        slot, ptr = (0x58,'r13') if dest==0xf0 else (0x70,'rbx')
        table = 0x7c8 if mode==0xb9a else 0x1338
        take('movabs rax, 0x346dc5d63886594b','imm')
        take(f'mov rcx, qword ptr [rsp + {slot:#x}]')
        take('mul qword ptr [rcx + 0x110]')
        take('shr rdx, 0xb')
        take(f'cmp rdx, qword ptr [r15 + {table+8:#x}]','disp')
        assert ins[pc].operands[0].imm in ins
        take('jae '+ins[pc].op_str)
        take(f'imul {ptr}, rdx, 0x510','imm')
        take(f'add {ptr}, qword ptr [r15 + {table:#x}]')
        take(f'mov word ptr [rsp + {buf:#x}], 0x156')
        take(f'lea rdi, [rsp + {buf:#x}]')
        take('call 0x44e0810')
    else:
        take(f'lea rdi, [{state} + 0x80]','disp')
    take(f'mov rsi, qword ptr [rsp + {buf-0x150:#x}]')
    take(f'mov rdx, qword ptr [rsp + {buf-0x148:#x}]')
    take(f'mov byte ptr [rsp + {buf:#x}], {presence}','disp')
    for j in range(2):
        take(f'movaps xmm{j}, xmmword ptr [rsp + {dest+j*16:#x}]')
    for j in range(2):
        take(f'movups xmmword ptr [rsp + {buf+1+j*16:#x}], xmm{j}','disp')
    stack = 0x6e0 if buf==0x2b0 else 0x700
    take(f'mov {r}, qword ptr [rsp + {stack:#x}]')
    take(f'mov qword ptr [rsp], {r}')
    take(f'movzx r8d, {flag}')
    take(f'lea rcx, [rsp + {buf:#x}]')
    if indexed:
        take(f'mov rdi, {ptr}')
    take('xor r9d, r9d')
    assert pc == call
    take(f'call {target:#x}','imm')
    return edits


def main():
    if not __debug__:
        raise SystemExit('assertions required')
    node = Path('artifacts/node/115/hl-node')
    digest = hashlib.sha256(node.read_bytes()).hexdigest()
    assert digest == parent['PIN']
    print('RE-010 #3914 #115',digest,capstone.__version__)
    with node.open('rb') as f:
        elf = ELFFile(f)
        eh = elf.get_section_by_name('.eh_frame')
        text = elf.get_section_by_name('.text')
        data, base = text.data(), text['sh_addr']
        for addr,start,end in bounds:
            _,back,delta,size = struct.unpack_from('<IIiI',eh.data(),addr-eh['sh_addr'])
            assert addr+4-back==0x103d604 and addr+8+delta==start and size==end-start
            print('receiver/helper FDE',hex(addr),hex(start),hex(end))
        for row,site in zip(parent['ROWS'],sites,strict=True):
            parent['check_fde'](eh,*row[:3])
            body = data[row[1]-base:row[2]-base]
            parent['verify'](body,row,False)
            for a in verify(row,site,body,True):
                bad = bytearray(body)
                bad[a-row[1]] ^= 1
                try:
                    verify(row,site,bytes(bad),False)
                except AssertionError:
                    print('rejected bit flip',hex(a))
                else:
                    raise AssertionError(hex(a))


if __name__=='__main__':
    main()
