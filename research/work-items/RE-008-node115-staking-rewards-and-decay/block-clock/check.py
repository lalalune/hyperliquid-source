"""Static arithmetic cross-check, Linux #115 staking clock. No target execution."""
import hashlib
import re
from pathlib import Path
import capstone

elf = Path("artifacts/node/115/hl-node").read_bytes()
sha = hashlib.sha256(elf).hexdigest()
assert sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-008 #3928", sha, "capstone", capstone.__version__)
start, end = 0x3c3f780, 0x3c403f7
assert f"{start:#x}\t{end:#x}\t3191\t.text\t0x1244304\t" in Path(
    "work/index/node-115-fde.tsv").read_text(encoding="utf-8")
body = elf[start-0x1000:end-0x1000]
print("dispatcher", hex(start), hex(end), hashlib.sha256(body).hexdigest())
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoder.detail = True
ins = {i.address: i for i in decoder.disasm(body,start)}
assert max(ins)+ins[max(ins)].size == end
for va,i in ins.items():
    if (0x3c3f7a1 <= va < 0x3c3f8b8 or 0x3c3f970 <= va < 0x3c3fa6e
            or 0x3c4020a <= va < 0x3c402ba or 0x3c40348 <= va < 0x3c40361
            or va in (0x3c3f938,0x3c3fad4,0x3c402fa)):
        print(hex(va), i.bytes.hex(), (i.mnemonic+" "+i.op_str).strip())
for va in (0x3c3f879,0x3c3fa17,0x3c40287):
    assert ins[va].mnemonic == "cmovg" and ins[va].op_str == "rax, rcx"
for va in (0x3c3f8af,0x3c3fa65,0x3c402b1):
    assert ins[va].mnemonic == "jbe"

def imm(va):
    arg = ins[va].operands[-1]
    assert arg.type == capstone.CS_OP_IMM
    return arg.imm

# Recover the strength-reduced arithmetic, including the cycle adjustment
# on the nonpositive-year path. All products here fit their native widths.
def elapsed(packed, seconds, nanos, k):
    year = packed >> k(0x3c3f7cf)
    prev = year - 1
    correction = 0
    if year <= 0:
        cycles = ((-prev * k(0x3c3f7ea)) >> k(0x3c3f7f1)) + 1
        prev += cycles * k(0x3c3f7f7)
        correction = cycles * (k(0x3c3f801) - (1 << 32))
    century = (prev * k(0x3c3f81f)) >> k(0x3c3f82d)
    day = ((packed >> k(0x3c3f807)) & k(0x3c3f80a)) + correction
    day += k(0x3c3f839) - (1 << 32) - century + (century >> k(0x3c3f841))
    day += (prev * k(0x3c3f813)) >> k(0x3c3f819)
    fraction = (nanos * k(0x3c3f857)) >> k(0x3c3f85e)
    return max(0, (day * k(0x3c3f84b) + seconds) * k(0x3c3f862) + fraction)

tests = Path("src/node115-staking/tests/block_clock.rs").read_text(encoding="utf-8")
rows = [tuple(map(int,m)) for m in re.findall(
    r"\((-?\d+), (\d+), (\d+), (\d+), (\d+)\),", tests)]
assert len(rows) == 13
for year, ordinal, sec, ns, want in rows:
    values = {elapsed(year << 13 | ordinal << 4 | flag, sec, ns, imm)
              for flag in range(16)}
    print(year, ordinal, sec, ns, "expected", want, "derived", sorted(values))
    assert values == {want}
for va in (0x3c3f839,0x3c3f85e,0x3c3f7cf):
    def corrupt(addr):
        return imm(addr) ^ int(addr == va)
    count = sum(elapsed(y << 13 | d << 4, s, n, corrupt) != expected
                for y,d,s,n,expected in rows)
    assert count
    print("mutated immediate",hex(va),"disagreements",count,"of",len(rows))

# Resolve the caller's GOT edge independently from the target's RELA table.
import subprocess
call = 0x22eda47
edge = next(decoder.disasm(elf[call-0x1000:call-0x1000+6],call))
assert edge.mnemonic == "call" and edge.bytes[:2] == b"\xff\x15"
slot = call + edge.size + edge.operands[0].mem.disp
assert slot == 0x64e4f40
print(hex(call), edge.bytes.hex(), edge.mnemonic, edge.op_str)
relocs = subprocess.check_output(["readelf","-rW","artifacts/node/115/hl-node"],text=True)
matches = [line for line in relocs.splitlines() if line.startswith(f"{slot:016x} ")]
assert len(matches) == 1 and matches[0].split()[2:] == ["R_X86_64_RELATIVE",f"{start:x}"]
print(matches[0])
