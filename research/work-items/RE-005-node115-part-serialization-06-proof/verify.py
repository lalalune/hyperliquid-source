"""Run from checkout root. Only the independently built probe is executed."""
from pathlib import Path
import hashlib
import struct
import subprocess
import sys
import capstone as cs
from capstone.x86 import X86_OP_IMM

assert sys.flags.optimize == 0
packet = Path(__file__).resolve().parent
crate = Path("src/node115-octet-record-encoder")
build = Path("work/p6")
elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-005 #3907 node115", digest, "python", sys.version.split()[0], "capstone", cs.__version__)
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
index = {}
for row in Path("work/index/node-115-fde.tsv").read_text().splitlines():
    if row.startswith("0x"):
        a, end, _, section, off, *_ = row.split()
        index[int(a, 16)] = int(end, 16), int(off, 16)


def show(i):
    print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def body(a):
    end, off = index[a]
    # .eh_frame pcrel sdata4, .text at file offset VA - 4096
    rel, size = struct.unpack_from("<iI", elf, off + 8)
    assert off + 8 + rel == a and a + size == end
    code = list(md.disasm(elf[a-4096:end-4096], a))
    starts = {i.address for i in code}
    assert code[-1].address + code[-1].size == end
    for i in code:
        if i.group(cs.CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if a <= dest < end:
                assert dest in starts
    print(f"FDE {off:x} {a:x}..{end:x} instructions={len(code)}")
    return code


def calls(code, dest):
    return [i for i in code if i.mnemonic == "call" and i.op_str == hex(dest)]


def rip(i):
    return i.address + i.size + i.operands[1].mem.disp


def layout(code, table, owner, emit=True):
    positions = {i.address: j for j, i in enumerate(code)}
    stop = next(j for j, i in enumerate(code) if i.mnemonic == "jmp")
    selector = code[stop-9:stop+1]
    assert [i.mnemonic for i in selector] == [
        "movabs", "mov", "lea", "inc", "sar", "and", "lea", "movsxd", "add", "jmp"]
    assert rip(selector[6]) == table
    if emit:
        for i in selector:
            show(i)
    result = {}
    for tag in (0, 2, 3, 5, 6):
        entry = table + struct.unpack_from("<i", elf, table + 4*tag)[0]
        arm = code[positions[entry]:]
        j = next(k for k, i in enumerate(arm) if i.op_str == hex(owner) and i.mnemonic == "call")
        prefix = arm[:j+1]
        if table == 0x935b00:
            assert calls(prefix, 0x58220e0) == [arm[3]]
            assert struct.unpack_from("<I", elf, rip(arm[0]))[0] == tag
            assert arm[5].mnemonic == "jne"
        else:
            assert arm[2].mnemonic == "je"
            assert arm[4].op_str == f"byte ptr [rax + rsi], {tag}"
            assert arm[6].op_str == "qword ptr [r14 + 0x20], rsi"
        assert arm[j+2].op_str == "rax, 8" and arm[j+3].mnemonic == "jne"
        assert [i.op_str for i in arm[j-4:j]] == [
            "qword ptr [rsp + 0x40], rax", "rdi, [rsp + 0x50]", "rsi, rsp", "rdx, r14"]
        regs, stack = {}, {}
        trailer = None
        for i in prefix:
            if emit:
                show(i)
            x = i.operands
            if i.mnemonic == "lea" and i.op_str.startswith("rax, [r15"):
                trailer = x[1].mem.disp
            if i.mnemonic == "movups":
                assert i.reg_name(x[1].mem.base) == "r15"
                regs[x[0].reg] = x[1].mem.disp
            if i.mnemonic == "movaps":
                assert i.reg_name(x[0].mem.base) == "rsp"
                stack[x[0].mem.disp] = regs[x[1].reg]
        offsets = [stack[k] for k in range(0, 64, 16)]
        if offsets != list(range(trailer-64, trailer, 16)):
            raise ValueError(f"tag {tag} inconsistent lanes {offsets} trailer={trailer}")
        result[tag] = offsets[0]
    assert len(calls(code, owner)) == 5
    return result


parent = body(0x5823210)
for dest in (0x581dc30, 0x581d360):
    edge, = calls(parent, dest)
    step = next(i for i in parent if i.address == edge.address + 16)
    assert step.mnemonic == "add" and step.operands[1].imm == 376
    show(edge)
    show(step)
size = body(0x581dc30)
writer = body(0x581d360)
mapping = layout(size, 0x935b00, 0x5967f70)
assert mapping == layout(writer, 0x935adc, 0x59681d0)
print("tag -> source", mapping)
for i in body(0x58220e0):
    if i.address <= 0x58220f7 or i.address == 0x582213a:
        show(i)
for owner, scalar in [(0x5967f70, 0x5822b90), (0x59681d0, 0x5822910)]:
    code = body(owner)
    edges = calls(code, scalar)
    assert len(edges) == 8
    for k, edge in enumerate(edges):
        load = code[code.index(edge)-3]
        assert load.op_str.startswith("rdx, qword ptr") and load.operands[1].mem.disp == k*8
        show(load)
        show(edge)
    for i in code:
        if 0x59682c7 <= i.address <= 0x59682e4 or 0x5968059 <= i.address <= 0x596806f:
            show(i)
    for i in body(scalar):
        if i.mnemonic in ("cmp", "mov") and i.op_str.endswith(("0xfb", "0xfc", "0xfd", "0x10000")):
            show(i)

# Change a real load displacement in a private copy, leaving valid instructions.
raw = bytearray(elf[0x581d360-4096:0x581dc24-4096])
assert raw[0x581d7c1-0x581d360] == 0x28
raw[0x581d7c1-0x581d360] = 0x38
try:
    layout(list(md.disasm(raw, 0x581d360)), 0x935adc, 0x59681d0, False)
except ValueError as error:
    print("rejected modified 581d7bd:", error)
else:
    raise RuntimeError("corrupt vector source accepted")

def encode(n):
    if isinstance(n, bool) or not 0 <= n <= 0xffffffffffffffff:
        raise ValueError("encode value out of u64 range: %r" % (n,))
    if n < 251:
        return bytes([n])
    width = 2 if n <= 65535 else 4 if n <= 0xffffffff else 8
    return bytes([{2: 251, 4: 252, 8: 253}[width]]) + n.to_bytes(width, "little")


def run(args, **kw):
    print("$", *args)
    return subprocess.check_output(args, **kw).decode().strip()


print(run(["rustc", "+1.95.0", "-V"]))
cargo = ["cargo", "+1.95.0"]
opts = ["--locked", "--offline", "-j2", "--manifest-path", str(crate/"Cargo.toml"),
        "--target-dir", str(build)]
print(run(cargo + ["test", *opts, "--test", "target_behavior_115", "--", "--test-threads=1"]))
run(cargo + ["build", *opts, "--lib"])
run(["rustc", "+1.95.0", "--edition=2024", str(packet.relative_to(Path.cwd())/"probe.rs"),
     "--extern", f"node115_octet_record_encoder={build}/debug/libnode115_octet_record_encoder.rlib",
     "-L", f"dependency={build}/debug/deps", "-o", str(build/"prefix")])
inputs = bytearray()
expected = []
high = 1 << 63
values = [0, 250, 251, 65535, 65536, 2**32-1, 2**32, 2**64-1]
for key in [0, high-1, *(high+i for i in range(9)), 2**64-1]:
    slot = (key + high + 1) & ((-(key >> 63)) & (2**64-1))
    for trailer in range(256):
        snapshot = bytearray((j*37+trailer) % 256 for j in range(376))
        struct.pack_into("<Q", snapshot, 0, key)
        if slot in mapping:
            base = mapping[slot]
            words = values[trailer % 8:] + values[:trailer % 8]
            if trailer in (0, 255):
                words = [0 if trailer == 0 else 2**64-1]*8
            struct.pack_into("<8QB", snapshot, base, *words, trailer)
            # Read back from the lane addresses recovered from both target passes.
            wire = bytes([slot]) + b"".join(encode(n) for n in struct.unpack_from("<8Q", snapshot, base))
            expected.append((wire + snapshot[base+64:base+65]).hex())
        else:
            expected.append("-")
        inputs.extend(snapshot)
actual = run([str(build/"prefix")], input=inputs).splitlines()
assert len(actual) == len(expected)
for j, (want, got) in enumerate(zip(expected, actual)):
    assert want == got, (j, want, got)
for j in (0, 1, 255, 7*256+251):
    print(j, actual[j])
print("matched", len(actual)-actual.count("-"), "unsupported", actual.count("-"),
      "output sha256", hashlib.sha256("\n".join(actual).encode()).hexdigest())
