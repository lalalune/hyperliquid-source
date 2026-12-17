"""Decode connection inputs, verify calls and compare an independent Rust build."""
import sys
import subprocess
import tempfile
from pathlib import Path
from hashlib import sha256

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "draw"))
from check import frame, decode, controls, image, node

for start, end in [(0x2cc1120, 0x2cc971b), (0x15ed960, 0x15edb81),
                   (0x2b14520, 0x2b14696), (0x5c842e0, 0x5c843a9)]:
    frame(start, end)
ops = decode([(0x2cc501d, 0x2cc526a), (0x15ed960, 0x15ed96e),
              (0x15eda39, 0x15eda79), (0x15edae7, 0x15edb6e),
              (0x2b14520, 0x2b14650), (0x5c842e0, 0x5c84310)])
pins = {
    0x2cc5029: "movzx eax, byte ptr [r15 + 0x10c]",
    0x2cc5031: "movzx ecx, byte ptr [r15 + 0x10d]",
    0x2cc5039: "mov edx, dword ptr [r15 + 0x108]",
    0x2cc50bf: "test al, al",
    0x2cc50c1: "jne 0x2cc50cb",
    0x2cc510d: "mov dword ptr [r15 + 0x2c0], edx",
    0x2cc511e: "mov byte ptr [r15 + 0x2cf], al",
    0x2cc5125: "mov byte ptr [r15 + 0x2d0], cl",
    0x2cc5134: "movsd qword ptr [rsp + 0x20], xmm0",
    0x2cc51d8: "movsd xmm0, qword ptr [rsp + 0x20]",
    0x2cc51de: "movsd qword ptr [r15 + 0x10a0], xmm0",
    0x2cc5201: "call 0x5c842e0",
    0x2cc5214: "movsd xmm0, qword ptr [r15 + 0x10a0]",
    0x2cc525d: "mov rsi, rbx",
    0x2cc5260: "mov edx, ebp",
    0x2cc5265: "call 0x2b14520",
    0x15edb0b: "mov ecx, 0x3b9aca00",
    0x2b14546: "call 0x5c842e0",
    0x2b1454e: "add r12, rbx",
    0x2b14551: "seto al",
    0x2b1455c: "jne 0x2b1457e",
    0x2b14560: "add ebp, r13d",
    0x2b14563: "cmp ebp, 0x3b9ac9ff",
    0x2b145c4: "mov qword ptr [rsp + 0x78], r12",
    0x2b145c9: "mov dword ptr [rsp + 0x80], ebp",
    0x2b145e3: "lea rdi, [r14 + 0x70]",
    0x2b14636: "movups xmmword ptr [r14 + 0x60], xmm0",
}
controls(ops, pins, [(a, -1) for a in (0x2cc5029, 0x2cc5031, 0x2cc5039,
    0x2cc50c1, 0x2cc510d, 0x2cc511e, 0x2cc5125, 0x2cc5265, 0x2b14546,
    0x2b1455c, 0x2b14563, 0x2b145e3)])


def rip(addr):
    ins = ops[addr]
    return addr + ins.size + ins.disp


assert rip(0x2cc50f4) == 0x60eced and ops[0x2cc5102].operands[1].imm == 29
label = image[0x60eced:0x60eced+29]
assert label == b"gossip_server_connect_to_peer"
print(hex(0x60eced), label.hex(), label)
rows = subprocess.check_output(["readelf", "-rW", node], text=True).splitlines()
for addr, symbol in [(0x64df508, "memcpy@GLIBC_2.14"), (0x64e1248, "clock_gettime@GLIBC_2.17"),
                     (0x64e0f70, "15ed960"), (0x64e1438, "5cf1ee0")]:
    row, = [r for r in rows if r.startswith(f"{addr:016x} ")]
    assert symbol in row.split()
    print(row)
assert rip(0x5c842ed) == 0x64e1248 and rip(0x2cc521d) == 0x64e0f70
assert rip(0x2b14585) == 0x64e1438
for size, call in [(0x2cc516b, 0x2cc5173), (0x2cc51c5, 0x2cc51d2),
                   (0x2cc5240, 0x2cc5248), (0x2b145e7, 0x2b145f0)]:
    assert ops[size].op_str == "edx, 0x4e0" and rip(call) == 0x64df508

# Only positive integral inputs in the helper's [1, 2^52) branch.
def duration(addr):
    loc = rip(addr)
    bits = int.from_bytes(image[loc:loc+8], "little")
    exponent = (bits >> 52) - 1023
    assert 0 <= exponent < 52
    mantissa = bits % (1 << 52) + (1 << 52)
    seconds, rem = divmod(mantissa, 1 << (52 - exponent))
    assert rem == 0
    print(hex(loc), hex(bits), seconds, "s, 0 ns")
    return seconds


short, long = duration(0x2cc50c3), duration(0x2cc50b7)
assert (short, long) == (5, 60)
expected = []
for a in range(256):
    state = bytearray(0x300)
    state[0x108:0x10e] = bytes([a, 128, 0, 255-a, a, (a*8 % 256) + a//32])
    for load, store in [(0x2cc5039, 0x2cc510d), (0x2cc5029, 0x2cc511e),
                        (0x2cc5031, 0x2cc5125)]:
        src, dst = ops[load], ops[store]
        n = dst.operands[0].size
        assert n == src.operands[1].size
        state[dst.disp:dst.disp+n] = state[src.disp:src.disp+n]
    key = state[0x2c0:0x2c4].hex(",").replace(",", ", ")
    flags = state[0x2cf:0x2d1].hex(",").replace(",", ", ")
    delta = long if state[ops[0x2cc5029].disp] else short
    line = f"[{key}] [{flags}] {delta}"
    for base in [0, 2**63-61, 2**63-60, 2**63-6, 2**63-5]:
        total = base + delta
        line += " overflow" if total >= 2**63 else f" {total}.999999999"
    expected.append(line)
src = Path("src/node115-peer-queue")
print("attempt.rs", sha256((src/"attempt.rs").read_bytes()).hexdigest())
for mode in ["debug", "release"]:
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["cargo", "build", "--quiet", "--locked", "--offline",
                        "--manifest-path", src/"Cargo.toml", "--target-dir", tmp]
                       + (["--release"] if mode == "release" else []), check=True)
        out = Path(tmp)/mode
        probe = Path(tmp)/"probe"
        subprocess.run(["rustc", "--edition=2021", here/"probe.rs", "--extern",
                        f"node115_peer_queue={out}/libnode115_peer_queue.rlib",
                        "-L", f"dependency={out}/deps", "-o", probe], check=True)
        data = subprocess.check_output([probe])
        actual = data.decode().splitlines()
        assert actual == expected
        print(mode, "256 projections, 1280 deadlines", sha256(data).hexdigest())
        for i in (0, 1, 255):
            print(actual[i])
