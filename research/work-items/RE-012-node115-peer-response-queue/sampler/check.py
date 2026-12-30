"""Static ELF checks and synthetic differential tests of independent Rust."""
import subprocess
import sys
import tempfile
from pathlib import Path
from hashlib import sha256

packet = Path(__file__).resolve().parent
sys.path.insert(0, str(packet.parent / "draw"))
from check import frame, decode, controls, image, node

frame(0x2933eb0, 0x293413c)
import contextlib, io
with contextlib.redirect_stdout(io.StringIO()) as listing:
    ops = decode([(0x2cc4950, 0x2cc4977), (0x2933eb0, 0x293413c)])
for line in listing.getvalue().splitlines():
    print(line.rstrip())
controls(ops, {
    0x2cc4972: "call 0x2933eb0",
    0x2933ebb: "mov rax, qword ptr [rsi]",
    0x2933ebe: "mov r13, qword ptr [rsi + 8]",
    0x2933ec2: "sub r13, rax",
    0x2933ec5: "jb 0x2934123",
    0x2933ece: "inc r13",
    0x2933ed1: "jne 0x2933f00",
    0x2933ee0: "cmp rcx, 0x3f",
    0x2933ef6: "mov rax, qword ptr [r12 + rcx*4 + 0x10]",
    0x2933f04: "bsr rcx, r13",
    0x2933f08: "not ecx",
    0x2933f0d: "shl rbp, cl",
    0x2933f10: "dec rbp",
    0x2933f30: "lea rdx, [rcx + 2]",
    0x2933f44: "mul r13",
    0x2933f47: "cmp rbp, rax",
    0x2933f4a: "jae 0x2934034",
    0x2933f50: "cmp rcx, 0x3f",
    0x2933f54: "jb 0x2933f30",
    0x2933f56: "jne 0x2933fa0",
    0x2933f58: "mov ebx, dword ptr [r12 + 0x10c]",
    0x2933feb: "mov qword ptr [r12 + 0x110], 1",
    0x2933ffc: "shl rax, 0x20",
    0x2934000: "or rax, rbx",
    0x2934008: "jmp 0x2933f44",
    0x2934019: "mov qword ptr [r12 + 0x110], 2",
    0x293402f: "jmp 0x2933f44",
    0x2934038: "add rax, rdx",
    0x29340f8: "shl rax, 0x20",
    0x29340fc: "or rax, r14",
    0x2934131: "mov esi, 0x19",
}, [(a, -1) for a in (0x2933ec5, 0x2933ed1, 0x2933f30, 0x2933f4a,
                       0x2933f50, 0x2933ffc, 0x2934019, 0x2934038)])
relocations = subprocess.check_output(["readelf", "-rW", node], text=True)
for slot, target, end, calls in (
    (0x64e0980, 0x5bba800, 0x5bbb030, [0x2933f97, 0x2933fd7, 0x2934091, 0x29340d6]),
    (0x64e0988, 0x5bb9850, 0x5bb99ad, [0x2933fe5, 0x2934013, 0x29340e1, 0x2934107]),
    (0x64df730, 0x1680e60, 0x1680e72, [0x2934136]),
):
    line, = [x for x in relocations.splitlines() if x.startswith(f"{slot:016x} ")]
    print(line)
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{target:x}"]
    frame(target, end)
    for addr in calls:
        op = ops[addr]
        mem = op.operands[0].mem
        assert op.mnemonic == "call" and op.reg_name(mem.base) == "rip"
        assert addr + op.size + mem.disp == slot
assert {i.address for i in ops.values() if i.mnemonic == "call" and i.address < 0x2cc4950} == {
    0x2933f97, 0x2933fd7, 0x2934091, 0x29340d6, 0x2933fe5,
    0x2934013, 0x29340e1, 0x2934107, 0x2934136}
op = ops[0x2934123]
literal = op.address + op.size + op.operands[1].mem.disp
assert literal == 0x5ffe2d and image[literal:literal+25] == b"cannot sample empty range"
print(hex(literal), image[literal:literal+25])

# Independent integer oracle. The number of accepted low products is
# width times the largest power of two strictly below 2^64 / width,
# except for the full-domain bypass handled separately.
base = 2**64
inputs, expected = [], []
for width in sorted({2**k + d for k in range(65) for d in (-1, 0, 1) if 1 <= 2**k+d <= base}):
    lo = (base-width)//3
    zone = width
    while zone*2 < base:
        zone *= 2
    for start in (0, 59, 61, 62, 63, 64):
        for pair in (0, 1, base-1, base//2, base//4, 0xfedcba9876543210,
                     zone//width-1, zone//width):
            stream = [pair, base-1, 0]
            for count, word in enumerate(stream, 1):
                high, low = divmod(width*word, base)
                if low < zone:
                    break
            consumed = start + count*2
            refill = int(consumed > 64)
            inputs.append(f"{lo} {lo+width-1} {start} {pair} {base-1} 0\n")
            expected.append(f"{lo+high} {consumed-64*refill} {refill}")
source = Path("src/node115-peer-queue/sampler.rs").read_text(encoding="utf-8")
print("sampler.rs", sha256(source.encode()).hexdigest(), "cases", len(inputs))
with tempfile.TemporaryDirectory(dir="work") as tmp:
    rs = Path(tmp)/"probe.rs"
    binary = rs.with_suffix("")
    for label, code in [("original", source), ("strict", source.replace("product as u64 <= limit", "(product as u64) < limit")),
                        ("reversed", source.replace("low | ((self.word() as u64) << 32)",
                                                    "(low << 32) | self.word() as u64"))]:
        rs.write_text(code+"\n"+(packet/"probe.rs").read_text(encoding="utf-8"), encoding="utf-8")
        subprocess.run(["rustc", "--edition=2021", "-O", rs, "-o", binary], check=True)
        actual = subprocess.check_output([binary], text=True, input="".join(inputs)).splitlines()
        assert len(actual) == len(expected)
        errors = [i for i, (x, y) in enumerate(zip(actual, expected)) if x != y]
        print(label, "mismatches", len(errors))
        if errors:
            i = errors[0]
            print(inputs[i].strip(), "expected", expected[i], "got", actual[i])
        assert bool(errors) == (label != "original")
