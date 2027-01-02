"""Static #115 referrer run admission and byte provenance."""
from pathlib import Path
import runpy

lib = runpy.run_path(str(Path(__file__).resolve().parents[1]/'i11358-referrer-merge-order/replay.py'))
ins, show, corrupt = (lib[k] for k in ('ins','show','corrupt'))
for f in (0x1311674,0x130f7dc,0xf3a9d8,0xf3aba0):
    lib['frame'](f)
for site,target in [(0x4f4099e,0x4f9c660),(0x4f39cce,0x4fa0780)]:
    if not (lib['lib']['destination'](ins[site]) == target):
        raise AssertionError()
    show(site-17,site+5)
    if not (ins[site-14].op_str == 'rsi, 0x41' and ins[site-10].mnemonic == 'setb'):
        raise AssertionError()
lib['compare'](0x4f9c660,0x4fa0780,{0x64eb3d0:0x64eb600},ins)
show(0x4f9c660,0x4f9c742)
show(0x4f9c790,0x4f9c9c4)


def check(code, verbose=False):
    def op(x):
        return code[0x4f90000+x]

    def imm(x):
        return op(x).operands[1].imm

    # Entry branch and short/long threshold expressions.
    if not (op(0xc6b8).mnemonic == 'jae' and op(0xc6cc).mnemonic == 'cmovb'):
        raise AssertionError()
    if not (op(0xc6db).mnemonic == 'bsr'):
        raise AssertionError()
    if not (op(0xc6f9).mnemonic == 'shr'):
        raise AssertionError()
    for n,want in [(21,11),(63,32),(64,32),(65,33),(126,63),(127,64),(128,64),
                   (4096,64),(4097,64),(4223,64),(4224,65),(8191,95),
                   (8192,96),(16383,127),(16384,128),(32768,192)]:
        if n < imm(0xc6b1):
            threshold = min(imm(0xc6c7), n-(n>>imm(0xc6ba)))
        else:
            bits = (n|imm(0xc6d7)).bit_length()-1
            shift = (bits>>imm(0xc6e1))+(bits&imm(0xc6e3))
            threshold = ((n>>shift)+(imm(0xc6e8)<<shift))>>imm(0xc6f9)
        if not (threshold == want):
            raise AssertionError()
        if verbose:
            print('n minimum',n,threshold)

    # Short tail or failed scan uses remaining count, not the failed prefix.
    if not (op(0xc8ff).op_str == 'rcx, rbp'):
        raise AssertionError()
    if not (op(0xc902).mnemonic == 'jb' and op(0xc902).operands[0].imm == 0x4f9c7af):
        raise AssertionError()
    if not (op(0xc7b4).mnemonic == 'je' and op(0xc7b4).operands[0].imm == 0x4f9c890):
        raise AssertionError()
    if not (op(0xc7c6).mnemonic == op(0xc898).mnemonic == 'cmovae'):
        raise AssertionError()
    if not (op(0xc89c).op_str == 'rcx, rcx'):
        raise AssertionError()
    if not (op(0xc7fe).op_str == 'rcx, [rax*2 + 1]'):
        raise AssertionError()
    if not (op(0xc9a9).op_str == 'rcx, [r14*2 + 1]'):
        raise AssertionError()
    if not (op(0xc90d).mnemonic == 'setns' and op(0xc91b).mnemonic == 'jne'):
        raise AssertionError()
    for n,left,scan,want in [(21,21,10,43),(64,64,31,65),(64,9,0,19),
                             (65,65,32,66),(65,65,33,67),(65,32,0,64),
                             (128,100,63,128),(128,100,64,129)]:
        minimum = min((n+1)//2,64)
        if scan >= minimum:
            tag = scan*2+1
        elif n < ins[0x4f40990].operands[1].imm:
            tag = 2*min(left,imm(0xc7c1))+1
        else:
            tag = 2*min(left,minimum)
        if not (tag == want):
            raise AssertionError()
        if verbose:
            print('n remaining prefix descriptor',n,left,scan,tag)

    # Distinct byte offsets as provenance, including both exterior guards.
    ops = [code[a] for a in sorted(code) if 0x4f9c950 <= a < 0x4f9c99c]
    if not (len(ops)==20):
        raise AssertionError()
    for start,n in [(0,2),(5,11),(1,32),(64,33),(7,64),(9,129)]:
        end = start+n
        mem = list(range((end+1)*80))
        left = (start << imm(0xc924))*(1+op(0xc928).operands[1].mem.scale)
        span = (n*(1+op(0xc934).operands[1].mem.scale)) << imm(0xc938)
        ptr = {'rcx':left+op(0xc712).operands[1].mem.disp,
               'rdx':left+span+op(0xc71b).operands[1].mem.disp}
        regs = {}
        for _ in range(n >> imm(0xc913)):
            for i in ops:
                d,s = i.operands
                if not (i.mnemonic=='movups' and d.size==s.size==16):
                    raise AssertionError()
                load = d.type == lib['cs'].CS_OP_REG
                m = (s if load else d).mem
                pos = ptr[i.reg_name(m.base)]+m.disp
                if not (not m.index and start*80 <= pos <= end*80-16):
                    raise AssertionError()
                if load:
                    regs[d.reg] = mem[pos:pos+16]
                else:
                    mem[pos:pos+16] = regs[s.reg]
            ptr['rcx'] += imm(0xc99c)
            ptr['rdx'] += imm(0xc9a0)
        expected = list(range(end+1))
        expected[start:end] = reversed(expected[start:end])
        if not (mem == [80*r+j for r in expected for j in range(80)]):
            raise AssertionError()
        if verbose:
            print('reverse start rows checked bytes',start,n,len(mem))


check(ins,True)
corrupt(check,0x4f9c902,'0f82a7feffff','0f86a7feffff')
corrupt(check,0x4f9c90d,'0f99c1','0f98c1')
corrupt(check,0x4f9c958,'0f1149c0','0f1149d0')
corrupt(check,0x4f9c99c,'4883c150','4883c140')
corrupt(check,0x4f9c6f9,'48d1ea','48d1e2')
