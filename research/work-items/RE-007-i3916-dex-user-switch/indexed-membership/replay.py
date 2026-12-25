"""RE-010 #3920. Only independently compiled Rust is executed."""
import io
import subprocess
import sys
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

if not __debug__:
    raise RuntimeError("requires assertions")
data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha256(data).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #3920", digest)
text = ELFFile(io.BytesIO(data)).get_section_by_name(".text")
delta = text["sh_addr"] - text["sh_offset"]
ends = {r["start"]: r["end"] for r in eh_frame_records(data)[1]}
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def body(start, size):
    assert ends[start] == start + size
    raw = data[start-delta:start-delta+size]
    print("FDE", hex(start), hex(ends[start]), sha256(raw).hexdigest())
    return raw


def decode(raw, base, log):
    code = list(md.disasm(raw, base))
    assert sum(i.size for i in code) == len(raw)
    if log:
        for i in code:
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str or "-")
    return {i.address-base: i for i in code}


def caller(raw, base, log):
    code = decode(raw, base, False)
    if log:
        for a, b in [(0x20d, 0x25a), (0x42b, 0x487), (0x4d5, 0x4dc)]:
            decode(raw[a:b], base+a, True)
    assert code[0x20d].op_str == "rdx, [r15 + 0x58]"
    assert code[0x243].op_str == "r13, qword ptr [rbx + 0x70]"
    assert code[0x250].op_str == "r13, 1"
    assert code[0x254].mnemonic == "jne" and code[0x254].operands[0].imm == base+0x42b
    args = [i.mnemonic+" "+i.op_str for off, i in code.items() if 0x433 <= off < 0x47b]
    assert args == [
        "mov rdi, qword ptr [rbx + 0x98]", "mov rsi, qword ptr [rbx + 0xa0]",
        "call 0x4717440", "mov rcx, qword ptr [rbx + 0x68]",
        "lea rdx, [rsp + 0x150]", "mov qword ptr [rsp + 0x10], rdx",
        "mov qword ptr [rsp + 0x18], rcx", "mov qword ptr [rsp + 0x20], r13",
        "add rbx, 0x78", "lea rdx, [rsp + 0x10]", "mov rdi, rbx", "mov rsi, rax",
        "call 0x3ee6740", "test rax, rax", "setne al"]
    assert code[0x4d5].op_str == "byte ptr [rsp + 0x1a8], al"


def reject(check, raw, base, offsets):
    for off in offsets:
        bad = bytearray(raw)
        bad[off] ^= 1
        try:
            check(bytes(bad), base, False)
        except AssertionError:
            print("rejected bit 0 at", hex(base+off))
        else:
            raise AssertionError(hex(base+off))


for base in [0x2c4d2f0, 0x55b8420, 0x55b93f0]:
    raw = body(base, 4040)
    caller(raw, base, True)
    reject(caller, raw, base, [0x246, 0x256, 0x442, 0x449, 0x44e, 0x460, 0x464, 0x471, 0x479])

assert sha256(body(0x4717440, 363)).hexdigest() == "3f621caba6f50fd5cacd184a1748efb0c12582e595915a58cc28bf793a074ec3"


def probe(raw, base, log):
    c = decode(raw, base, log)
    assert c[0x7e].mnemonic == "jae" and c[0x7e].operands[0].imm == base+0x11f
    assert c[0x77].op_str == "rdi, qword ptr [r14 - 8]"
    assert c[0xbb].mnemonic == "pmovmskb"
    assert c[0xbf].op_str == "edi, 0xffff"
    assert c[0xc5].mnemonic == "jne" and c[0xc5].operands[0].imm == base+0x50
    assert c[0xd0].op_str == "xmm2, xmm1"
    assert c[0x109].mnemonic == "cmovne"
    shift = c[7].operands[1].imm
    stride = c[0x8b].operands[-1].imm
    fields = [(c[o].operands[1].mem.disp, c[o].operands[1].size) for o in (0x97, 0xaa)]
    width = c[0x39].operands[1].size
    step = c[0xe2].operands[1].imm
    assert (shift, stride, fields, width, step) == (57, 152, [(128, 16), (144, 4)], 16, 16)
    assert sha256(raw).hexdigest() == "9fb55735a6acbcde9cff493b5bb1781d63ea497da9db06815ae4ecc60ad43c2c"
    return shift, stride, fields, width, step


base = 0x3ee6740
raw = body(base, 316)
shift, stride, fields, width, step = probe(raw, base, True)
reject(probe, raw, base, [10, 0x7a, 0x7f, 0x8e, 0x9c, 0xaf, 0xc0, 0xc6, 0xe5, 0x10a])

# Static oracle in memory coordinates. Group starts use the closed-form
# triangular displacement. Candidate masks are exhausted from low to high.
def expected(rows, key, h, controls, indices):
    n = len(indices)
    for group in range(n // width):
        pos = (h + step * group * (group + 1) // 2) % n
        block = controls[pos:pos+width]
        bits = sum((v == h >> shift) << j for j, v in enumerate(block))
        while bits:
            slot = (pos + (bits & -bits).bit_length() - 1) % n
            row = indices[~slot] * stride
            candidate = b"".join(rows[row+d:row+d+s] for d, s in fields)
            if key == candidate:
                return 8 * slot
            bits &= bits - 1
        if 255 in block:
            return None
    raise ValueError("fixture lacks terminating group")


source = Path("src/node115-dex-registry-user-switch/tests/probe.rs")
driver = source.read_text() + """
fn main() {
    assert_eq!(std::mem::size_of::<Row>(), 152);
    assert_eq!(std::mem::offset_of!(Row, key), 128);
    let rows: [Row; 3] = std::array::from_fn(|i| Row {
        opaque: [0x44;128], key: [i as u8;20], tail: [0x55;4] });
"""
rows = b"".join(bytes([68])*128 + bytes([i])*20 + bytes([85])*4 for i in range(3))
count = 0


def case(name, start, tag, slots, empty, bit=None):
    global driver, count
    h = (tag << shift) | start
    ctrl = [128]*64
    ctrl[empty] = 255
    indices = [0]*64
    for slot, idx in slots:
        ctrl[slot] = tag
        indices[~slot] = idx
    ctrl += ctrl[:16]
    key = bytearray([2]*20)
    if bit is not None:
        key[bit//8] ^= 1 << (bit % 8)
    result = expected(rows, key, h, ctrl, indices)
    expr = "None" if result is None else f"Some({result})"
    print(name, bit, expr)
    driver += f"""
    assert_eq!(Table {{indices: &{indices}, controls: &{ctrl}}}
        .find(&rows, &{list(key)}, {h}), {expr}, "{name} {bit}");
"""
    count += 1


case("wrap-first-of-two", 61, 127, [(62, 0), (1, 2), (4, 2)], 63)
case("slot-zero", 63, 0, [(0, 2)], 2)
case("third-group", 5, 50, [(6, 1), (22, 0), (55, 2)], 57)
case("fourth-group", 5, 50, [(6, 1), (22, 0), (38, 2)], 39)
case("empty-stops", 0, 20, [(2, 0), (17, 2)], 15)
case("last-lane", 0, 64, [(15, 2)], 1)
for bit in range(160):
    case("key-bit", 0, 64, [(15, 2)], 1, bit)
out = Path("work/i3920/probe-cases")
subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                "-", "-o", out], input=(driver+"}\n").encode(), check=True)
subprocess.run([out], check=True)
print("Rust cases passed", count)
