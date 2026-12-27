import re
def check_manifest():
    """Every file the manifest names must exist with its exact committed digest, and every
    packet evidence file must be named by the manifest, so tampering or truncating evidence fails."""
    manifest_path = Path(__file__).resolve().parent / 'MANIFEST.sha256'
    here = manifest_path.parent
    manifest = {}
    for line in manifest_path.read_text().splitlines():
        if not line.strip():
            continue
        digest, name = line.split(None, 1)
        name = name.lstrip('*').strip()
        if name in manifest:
            raise SystemExit('manifest lists %s twice' % name)
        if len(digest) != 64 or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise SystemExit('malformed manifest digest for %s' % name)
        path = here / name
        if not path.is_file():
            raise SystemExit('manifest names a missing file: %s' % name)
        if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
            raise SystemExit('manifest digest mismatch for %s' % name)
        manifest[name] = digest
    for entry in sorted(here.iterdir()):
        if entry.is_file() and entry.name != 'MANIFEST.sha256' and entry.name not in manifest:
            raise SystemExit('packet file not named by MANIFEST.sha256: %s' % entry.name)
    return manifest


check_manifest()

"""Run from repository root. Only the independently compiled probe is executed."""
import hashlib
import math
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
crate = Path("src/node115-vault-redistribution")
digest = hashlib.sha256(target.read_bytes()).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-001 #3925 part-vaults-04 Linux AMD64 #115", digest)
print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)
for cmd in (["readelf", "--version"], ["rustc", "+1.95.0", "-V"]):
    print(sp.check_output(cmd, text=True).splitlines()[0])

ranges = [(0x44ad9e0, 0x44ae31f), (0x44ae810, 0x44af2e1)]
with sp.Popen(["readelf", "-wf", target], stdout=sp.PIPE, text=True) as proc:
    found = [line.strip() for line in proc.stdout if " FDE " in line and
             any(f"pc={a:016x}..{b:016x}" in line for a, b in ranges)]
    assert proc.wait() == 0
assert len(found) == 2
print(*found, sep="\n")

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
with target.open("rb") as f:
    elf = ELFFile(f)

    def read(va, size):
        f.seek(next(elf.address_offsets(va, size)))
        return f.read(size)

    scale, threshold, floor = [struct.unpack("<d", read(a, 8))[0]
                               for a in (0x4599a0, 0x459920, 0x459ba0)]
    assert (scale, threshold, floor) == (1e6, 1e-7, 1e-15)
    bodies = [read(a, b-a) for a, b in ranges]


def decode(raw, bounds):
    start, end = bounds
    ins = {i.address: i for i in md.disasm(raw, start)}
    last = ins[max(ins)]
    assert last.address + last.size == end
    return ins


def show(i):
    print(f"{i.address:x} {i.bytes.hex():20} {i.mnemonic} {i.op_str}")


caller = decode(bodies[1], ranges[1])
xref = caller[0x44aee4c]
assert (xref.mnemonic, xref.op_str) == ("call", "0x44ad9e0")
show(xref)
body = decode(bodies[0], ranges[0])
edges = 0
for i in body.values():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].type == cs.CS_OP_IMM and i.operands[0].imm in body
        edges += 1
print("callee bytes", len(bodies[0]), "instructions", len(body), "internal jumps", edges)

# Exact decoded dataflow from flat dispatch to the common numerator guard.
def check_walk(ins):
    actual = [i.mnemonic + " " + i.op_str for a, i in ins.items()
              if 0x44adf70 <= a < 0x44adff4]
    expected = """mov rax, qword ptr [rsp + 0x30]
test rax, rax
je 0x44ae0c1
mov rcx, qword ptr [rsp + 0x28]
lea rdx, [rcx + 1]
mov rsi, qword ptr [rsp + 0x18]
cmp rdx, rsi
mov edx, 0
cmovb rsi, rdx
mov rdx, qword ptr [rsp + 0x20]
neg rsi
add rsi, rcx
inc rsi
mov qword ptr [rsp + 0x28], rsi
dec rax
mov qword ptr [rsp + 0x30], rax
shl rcx, 5
mov rax, qword ptr [rdx + rcx + 0x10]
mov qword ptr [rsp + 0x90], rax
movups xmm0, xmmword ptr [rdx + rcx]
movaps xmmword ptr [rsp + 0x80], xmm0
movsd xmm0, qword ptr [rdx + rcx + 0x18]
mov eax, dword ptr [rsp + 0x90]
mov dword ptr [rsp + 0xe0], eax
movaps xmm1, xmmword ptr [rsp + 0x80]
movaps xmmword ptr [rsp + 0xd0], xmm1""".splitlines()
    assert actual == expected, "walk mismatch"


check_walk(body)
for a, op in {
    0x44ade7a: "jne 0x44ade93", 0x44ade93: "mov eax, 2",
    0x44adf14: "cmp rax, 2", 0x44adf18: "je 0x44adf70",
    0x44ae009: "ja 0x44ae04b", 0x44ae02f: "jne 0x44ae04b",
    0x44ae053: "mov rdx, r13", 0x44ae056: "call 0x3cd3550",
    0x44ae097: "call 0x3f19c20", 0x44ae0a2: "movsd qword ptr [rax], xmm0",
    0x44ae0ab: "cmp rax, 2", 0x44ae0af: "jne 0x44adf20",
    0x44ae0b5: "jmp 0x44adf70",
}.items():
    assert body[a].mnemonic + " " + body[a].op_str == op
for a, i in body.items():
    if (0x44ade57 <= a <= 0x44ade7a or 0x44ade93 <= a <= 0x44adeb5 or
        0x44adf04 <= a <= 0x44adf18 or 0x44adf70 <= a <= 0x44ae056 or
            0x44ae097 <= a <= 0x44ae0b5):
        show(i)

for addr, replacement in [(0x44adf96, 0x46), (0x44adfb6, 4), (0x44adfd5, 20)]:
    damaged = bytearray(bodies[0])
    damaged[addr-ranges[0][0]] = replacement
    mutated = decode(bytes(damaged), ranges[0])
    try:
        check_walk(mutated)
    except AssertionError as error:
        assert str(error) == "walk mismatch"
        print("rejected", hex(addr), hex(replacement))
    else:
        raise AssertionError("accepted damaged walk")

# Independent indexed reference using the checked instruction operands.
stride = 1 << body[0x44adfb3].operands[1].imm
offset = body[0x44adfd0].operands[1].mem.disp
width = body[0x44adfc4].operands[1].size + body[0x44adfd6].operands[1].size
nums = [threshold, math.nextafter(threshold, 0), -1., 3.25, math.inf,
        math.nan, sys.float_info.max, 0., math.nextafter(threshold, math.inf)]
inputs = bytearray()
expected = bytearray()
cases = wraps = 0
for cap in range(10):
    rows = b"".join(bytes((j*17+i) % 256 for j in range(20)) + b"PAD!" +
                    struct.pack("<d", nums[i]) for i in range(cap))
    for head in range(max(1, cap)):
        for count in range(cap+1):
            for prior, delta in [(3000000, -1000000), (-1, 2), (7, -7),
                                 (2**63-1, 1), (-2**63, -1)]:
                inputs.extend(struct.pack("<BBBqq", cap, head, count, prior, delta) + rows)
                cases += 1
                wraps += head + count > cap
                d = min(2**63-1, max(0, prior + delta)) / scale
                cursor = head
                for _ in range(count):
                    base = cursor * stride
                    cursor += 1
                    if cursor >= cap:
                        cursor -= cap
                    n, = struct.unpack_from("<d", rows, base + offset)
                    q = 0.0
                    if n >= threshold and math.isfinite(n) and d >= floor:
                        q = n / d
                    expected.extend(rows[base:base+width])
                    expected.extend(struct.pack("<d", q if math.isfinite(q) else 0.0))

Path("work").mkdir(exist_ok=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libvault_flat.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2021", "-O"]
    sp.run(rust + ["--crate-name", "vault_flat", "--crate-type=rlib",
                   crate / "flat.rs", "-o", lib], check=True)
    sp.run(rust + [packet / "probe.rs", "--extern", f"vault_flat={lib}",
                   "-o", exe], check=True)
    actual = sp.check_output([exe], input=inputs)
assert len(actual) == len(expected)
for pos in range(0, len(actual), 28):
    assert actual[pos:pos+28] == expected[pos:pos+28], pos
print("cases", cases, "crossing end", wraps, "ordered writes", len(actual)//28)
print("Rust and static reference agree", hashlib.sha256(actual).hexdigest())
