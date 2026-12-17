"""Run at repo root. Only the local Rust projection is compiled and run."""
import hashlib
import itertools
import struct
import subprocess
from collections import Counter
from pathlib import Path
import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
crate = Path("src/node115-risk-candidate-scan")
out = Path("work/part03")
out.mkdir(parents=True, exist_ok=True)
target = Path("artifacts/node/115/hl-node")
sha = lambda data: hashlib.sha256(data).hexdigest()
digest = sha(target.read_bytes())
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-015 #3921 node #115", digest, "capstone", cs.__version__, "pyelftools", elftools.__version__)
start, end = 0x2f063f0, 0x2f06b22
slot = 0x64e4ea8
with target.open("rb") as stream:
    elf = ELFFile(stream)
    def read(va, n):
        offset, = elf.address_offsets(va, n)
        stream.seek(offset)
        return stream.read(n)

    # .eh_frame zPLR, signed PC-relative 4-byte initial location.
    cie = read(0x103d604, 25)
    assert cie[9:14] == b"zPLR\0" and cie[24] == 0x1b
    for addr, lo, hi in [(0x11bedf4, start, end), (0x12aa518, 0x4524e40, 0x4524fb1),
                         (0x118e550, 0x2c7fd80, 0x2c80666)]:
        size, back, rel, length = struct.unpack("<IIiI", read(addr, 16))
        assert size >= 12 and addr+4-back == 0x103d604
        assert addr+8+rel == lo and length == hi-lo
        print("FDE", hex(addr), hex(lo), hex(hi))
    reloc = {a: v for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if t == 8}
    body = read(start, end-start)
    caller = read(0x2c80135, 6)
    one, scale, cap = [struct.unpack("<d", read(a, 8))[0] for a in (0x4592b0, 0x4599a0, 0x459128)]
    assert (one, scale, cap) == (1., 1e6, 1e15)

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
def rip(i):
    assert i.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return i.address+i.size+i.disp

def check_edges(data):
    code = {i.address: i for i in md.disasm(data, start)}
    for pc, dest in [(0x2f06648, 0x2f06a3f), (0x2f06662, 0x2f06a99),
                     (0x2f067fc, 0x2f068e7), (0x2f0680a, 0x2f06921)]:
        if code[pc].mnemonic != "jo" or code[pc].operands[0].imm != dest:
            raise ValueError(hex(pc))
    return code

code = check_edges(body)
assert sha(body) == "50233ee3830cb90b0f76e54c7cf42126a433c7d336db2ad929e9565b5bc88247"
assert sum(i.size for i in code.values()) == end-start
jumps = [i for i in code.values() if i.group(cs.CS_GRP_JUMP)]
assert all(i.operands[0].type == cs.x86.X86_OP_IMM and i.operands[0].imm in code for i in jumps)
print("scan", sha(body), len(body), "bytes", len(code), "instructions", len(jumps), "direct branches")
call, = md.disasm(caller, 0x2c80135)
assert call.mnemonic == "call" and reloc[rip(call)] == start
print(hex(call.address), call.bytes.hex(), "call via", hex(rip(call)), "->", hex(start))
assert code[0x2f065d1].operands[0].imm == 0x2ee49a0
for pc, dest in [(0x2f065ed, 0x38b54b0), (0x2f06639, 0x3beb700),
                 (0x2f06a48, 0x4524e40), (0x2f06aa2, 0x4524e40)]:
    assert reloc[rip(code[pc])] == dest
    print(hex(pc), "RELATIVE", hex(rip(code[pc])), "->", hex(dest))
for pc in (0x2f06745, 0x2f0690c, 0x2f06a48, 0x2f06aa2):
    assert rip(code[pc]) == slot
for pc in (0x2f068e9, 0x2f06926):
    assert code[pc].op_str == "rdx" and code[pc].mnemonic == "call"
for i in code.values():
    if any(a <= i.address < b for a,b in [
        (0x2f06645,0x2f06668), (0x2f0673e,0x2f0674c), (0x2f067f4,0x2f06810),
        (0x2f068e7,0x2f0695b), (0x2f06a3f,0x2f06a72), (0x2f06a99,0x2f06acf)]):
        print(f"{i.address:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")
bad = bytearray(body)
bad[0x2f067fc-start+1] ^= 1
try:
    check_edges(bytes(bad))
except ValueError as e:
    assert str(e) == "0x2f067fc"
    print("rejected JO -> JNO at", e, "before hash comparison")
else:
    raise AssertionError("inverted overflow accepted")

# Two rows: upper=0 rejects positive products, then unbounded. |q|=1.
# Use the wrapped sign and x86 OF, including SETNS on the wrapped SUB.
sign = 1 << 63
mask = 2*sign-1
def oracle(helper, incoming, adjustment, held, word, q):
    events = []
    def alu(x, y, label, sub=False):
        raw = (x-y if sub else x+y) & mask
        if (x ^ raw) & ((x ^ y) if sub else ~(x ^ y)) & sign:
            events.append(label)
            if sub:
                raw = sign-1 + int(raw < sign)
            else:
                raw = sign ^ (mask if raw & sign else 0)
        return raw-2*sign if raw & sign else raw

    subtotal = alu(helper, incoming, "I")
    if adjustment < 0:
        return "stop " + "".join(events)
    base = alu(subtotal, adjustment, "A")
    result = "negative"
    if word >= 0:
        for w, h in ("WH", "wh"):
            diff = alu(alu(base, word, w), held, h, True)
        candidate = (float(diff)/scale)/(one/2-q)
        result = str(struct.unpack("<Q", struct.pack("<d", candidate))[0]) if 0 < candidate <= cap else "none"
    return f"{base} {result} " + "".join(events)

edges = [-sign, -sign+1, -1, 0, 1, sign-2, sign-1]
cases = list(itertools.product(edges, edges, [-1,0,1,sign-1], edges, [-1,0,1,sign-1], [-1,1]))
expected = [oracle(*v) for v in cases]
payload = "".join(" ".join(map(str,v))+"\n" for v in cases)
print("site totals", dict(Counter("".join(s.split(" ")[-1] for s in expected))))
print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip())
for path in sorted(crate.glob("*.rs")):
    print(path, sha(path.read_bytes()))
for opt in ("0", "3"):
    args = ["rustc", "+1.95.0", "--edition=2021", "-C", "opt-level="+opt]
    lib = out/"libscan.rlib"
    exe = out/"probe"
    for cmd in [args+["--crate-name", "scan", "--crate-type=rlib", str(crate/"lib.rs"), "-o", str(lib)],
                args+[str(packet/"probe.rs"), "--extern", "scan="+str(lib), "-o", str(exe)]]:
        print(" ".join(cmd))
        subprocess.run(cmd, check=True)
    raw = subprocess.check_output([exe], input=payload, text=True)
    got = raw.splitlines()
    assert len(got) == len(expected)
    for v, actual, wanted in zip(cases, got, expected):
        assert actual == wanted, (v, actual, wanted)
    print("opt", opt, len(got), "matched", sha(raw.encode()))
