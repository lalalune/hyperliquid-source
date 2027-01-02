"""Static ELF VA analysis only. Run at repository root."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from, iter_unpack
import capstone as cs

elf = Path('artifacts/node/115/hl-node').read_bytes()
digest = sha256(elf).hexdigest()
if not __debug__ or digest != 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301':
    raise SystemExit('require unmodified #115 and assertions')
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
slots = {a:v for a,t,v in iter_unpack('<QQq', elf[0x6be8:0x16a8b0]) if t == 8}
ins = {}
bodies = {}


def frame(f):
    _, c, d, n = unpack_from('<IIiI', elf, f)
    if not (f+4-c in (0xca6ed8, 0x103d604)):
        raise AssertionError()
    a = f+8+d
    data = bodies[a] = elf[a-4096:a-4096+n]
    print(f'FDE {f:x} {elf[f:f+16].hex()} {a:x}..{a+n:x}', sha256(data).hexdigest())
    for i in md.disasm(data, a):
        ins[i.address] = i
    if not (i.address+i.size == a+n):
        raise AssertionError()


def show(a, b):
    while a < b:
        i = ins[a]
        print(f'{a:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}'.rstrip())
        a += i.size
    if not (a == b):
        raise AssertionError()


def destination(i):
    if not (i.mnemonic == 'call'):
        raise AssertionError()
    if i.disp_size:
        if not (i.operands[0].mem.base == cs.x86.X86_REG_RIP):
            raise AssertionError()
        return slots[i.address+i.size+i.disp]
    return i.operands[0].imm


def route(n, kept, code):
    # Follow unsigned branches with the post-call count supplied separately.
    pc = 0x2daff70
    calls = []
    for _ in range(70):
        i = code[pc]
        pc += i.size
        if i.mnemonic == 'cmp':
            left = {'rsi':n, 'rdx':kept}[i.reg_name(i.operands[0].reg)]
            right = i.operands[1].imm
        elif i.mnemonic.startswith('j'):
            if {'jmp':True, 'jae':left >= right, 'jbe':left <= right}[i.mnemonic]:
                pc = i.operands[0].imm
        elif i.mnemonic == 'call':
            calls.append(destination(i))
        elif i.mnemonic == 'ret':
            return calls
    raise AssertionError('no return')


def verify(code, verbose=False):
    for n,k in [(0,0),(1,1),(2,2),(20,19),(21,21),(64,64),(65,64),(65,65)]:
        expected = ([] if n < 2 else [0x26cf880 if n <= 20 else 0x4f408e0])
        expected += [0x23180c0, 0x24d2b00 if k <= 64 else 0x23b5a10]
        actual = route(n,k,code)
        if not (actual == expected):
            raise AssertionError()
        if verbose:
            print(n,k,*(hex(x) for x in actual))


if __name__ == '__main__':
    print(digest, cs.__version__)
    for f in (0x11366b4,0x11a3a5c,0x10f64e8,0x1118cbc,0x1104d90,0xd436f0,
              0x10ed698,0x10a9ed0,0x1311674,0x130f7dc,0xf3a9d8,0xf3aba0):
        frame(f)
    for a,d in [(0x273bbe8,0x2daff70),(0x23b5a26,0x22c9290),(0x23b5ae5,0x1cde9f0),
                (0x23b5b5a,0x26cf880),(0x23b5b7b,0x4f39c10),(0x2db0050,0x4f408e0)]:
        if not (destination(ins[a]) == d and d in bodies):
            raise AssertionError()
        print(f'{a:x} -> {d:x}')
    for a,b in [(0x273bbd7,0x273bbf2),(0x2daff70,0x2db005b),(0x24d2b0d,0x24d2b27),
                (0x23b5a10,0x23b5b86),(0x26cf92b,0x26cf93d)]:
        show(a,b)
    verify(ins, True)
    for a in (0x2daff8f,0x2db0031,0x2daffac):
        raw = bytearray(ins[a].bytes)
        raw[-1] -= 1
        try:
            verify(ins | {a:next(md.disasm(bytes(raw),a))})
        except AssertionError:
            print(f'rejected {a:x} {raw.hex()}')
        else:
            raise AssertionError(a)
    x,y = 0x4f408e0,0x4f39c10
    fields = set()
    for a,i in sorted(ins.items()):
        if x <= a < x+len(bodies[x]) and i.mnemonic == 'call':
            j = ins[y+a-x]
            off = i.disp_offset or i.imm_offset
            if not (off == (j.disp_offset or j.imm_offset) == i.size-4 == j.size-4):
                raise AssertionError()
            fields.update(range(a-x+off,a-x+i.size))
            show(a,a+i.size)
            show(j.address,j.address+j.size)
            print(hex(destination(i)),hex(destination(j)))
            if destination(i) != destination(j):
                if not ((destination(i),destination(j)) == (0x4f9c660,0x4fa0780)):
                    raise AssertionError()
    diff = [k for k,(l,r) in enumerate(zip(bodies[x],bodies[y],strict=True)) if l != r]
    print('raw differences',diff,'mask',sorted(fields))
    if not (set(diff) <= fields):
        raise AssertionError()
