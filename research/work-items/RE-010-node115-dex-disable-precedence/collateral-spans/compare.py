import hashlib, subprocess, sys, capstone as cs

print('capstone', cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
elf = open(sys.argv[1], 'rb')

def ins(va):
    elf.seek(va - 0x1000)
    return next(md.disasm(elf.read(15), va))

base = ins(0x2c46c9a).operands[1].imm
cap, head, length = [base + ins(va).operands[1].mem.disp
                     for va in (0x446a0c5, 0x446a110, 0x446a104)]
stride = 1 << ins(0x446a14d).operands[1].imm
for va in (0x3d71800, 0x3d71960):
    assert ins(va).operands[1].mem.disp == stride
flag = ins(0x3d7180f).operands[0].mem.disp
for va, jump, dest in [(0x3d7180f,0x3d71816,0x3d71844), (0x3d71975,0x3d7197c,0x3d719af)]:
    assert ins(va).operands[0].mem.disp == flag and ins(va).operands[1].imm == 0
    assert ins(jump).mnemonic == 'je' and ins(jump).operands[0].imm == dest
    assert ins(dest).operands[1].size == 8 and ins(dest).operands[1].mem.disp == 0
print('header', cap, head, length, 'stride', stride, 'flag', flag)

# Trace the pointer arithmetic of 446a110..446a162 on valid nonempty headers.
# R8+2f0 is rebased to byte offset zero in the supplied allocation.
def spans(rax, rdx, rsi):
    if not rsi:
        return b''
    rcx = rax if rdx >= rax else 0
    rdx -= rcx
    rdi = rax - rdx
    rcx = rsi - rdi
    if rcx <= 0:
        rax = rsi + rdx
        rcx = 0
    return list(range(rdx*stride, rax*stride, stride)) + list(range(0, rcx*stride, stride))

data = bytearray()
expected = [[], [], []]
for n in range(9):
    for start in range(max(1,n)):
        for size in range(n+1):
            offsets = spans(n, start, size)
            for mask in range(1 << n):
                header = bytearray([0xde])*0x398
                for pos, value in [(cap,n),(head,start),(length,size)]:
                    header[pos:pos+8] = value.to_bytes(8,'little')
                rows = bytearray([0xff])*128
                for j in range(n):
                    pos = j*stride
                    rows[pos:pos+8] = ((1 << 63) + j%5).to_bytes(8,'little')
                    rows[pos+flag] = (128 + j) if mask >> j & 1 else 0
                data.extend(header + rows)
                for output, order, test in zip(expected, [offsets, sorted(offsets), offsets],
                                               [flag, flag, flag+1]):
                    output.append(b''.join(rows[p:p+8] for p in order if rows[p+test] == 0))
raw = subprocess.check_output([sys.argv[2]], input=data)
actual = []
i = 0
while i < len(raw):
    end = i + 1 + 8*raw[i]
    actual.append(raw[i+1:end])
    i = end
assert i == len(raw) and len(actual) == len(expected[0])
print('input/output SHA256', hashlib.sha256(data).hexdigest(), hashlib.sha256(raw).hexdigest())
for name, values in zip(['target','physical_order','padding_as_flag'], expected):
    diff = sum(a != b for a,b in zip(actual, values))
    print(name, 'mismatches', diff, 'of', len(values))
    assert (diff == 0) == (name == 'target')
