"""Static #115 branch comparison against frozen physical account traces."""
from pathlib import Path
import hashlib
import struct
import subprocess
import capstone

assert __debug__
root = Path(__file__).resolve().parent.parent
elf = Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(elf).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-004 #115", digest, capstone.__version__)
for cmd in ("rustc -V", "cargo -V", "python3 -V"):
    print(subprocess.check_output(cmd.split(), text=True).strip())
for name in ("src/spot_balance.rs", "src/solvency.rs", "tests/spot_balance.rs", "Cargo.lock"):
    print(name, hashlib.sha256((Path("src/node115-fees")/name).read_bytes()).hexdigest())

fde = 0xf87298
delta, size = struct.unpack_from("<iI", elf, fde+8)
start = fde+8+delta
assert (start, start+size) == (0x560eb10, 0x560f890)
print("FDE", hex(fde), hex(start), hex(start+size))
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
code = {}
for a, b in [(0x560f1f5,0x560f272), (0x560f280,0x560f2f6),
             (0x560f3cf,0x560f3df), (0x560f48e,0x560f513)]:
    for i in md.disasm(elf[a-4096:b-4096], a):
        print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str)
        code[i.address] = i
    assert i.address+i.size == b
for va, off, dest in [(0x560f238,0x14d858,0x3bf4cb0),(0x560f2de,0x14adb0,0x3beb980)]:
    i = code[va]
    assert struct.unpack_from("<QQQ",elf,off) == (va+i.size+i.disp,8,dest)
    print("RELA",hex(off),elf[off:off+24].hex())
assert [code[x].disp for x in [0x560f200,0x560f259,0x560f26a,0x560f2ee,0x560f4c0]] == [
    0x790, 0x7d0, 0x7c8, 0x4e0, 0x798]
assert code[0x560f3cf].operands[1].imm == 0x510
for va, op, dest in [(0x560f241,"js",0x560f86b),(0x560f264,"je",0x560f48e),
                     (0x560f4be,"jae",0x560f513),(0x560f4cb,"jge",0x560f513)]:
    assert (code[va].mnemonic,code[va].operands[0].imm) == (op,dest)
reject = code[0x560f4fa].operands[1].imm
assert reject == 0x187
traces = [s for s in (root/"spot-collection/offline.log").read_text(encoding="utf-8").splitlines()
          if s.startswith("trace ")]
print("traces", hashlib.sha256("\n".join(traces).encode()).hexdigest())
cases = {}
for s in traces:
    *key, base, names, steps = map(int,s.split()[1:])
    assert 0 <= base < 2**63
    for n, vf, sf in [(0,8,131),(2,8,136),(2,8,137),(2,7,138),(2,8,-1)]:
        # The fixture uses exact binary fractions and no overflowing sums.
        signed = base + sum(int(a*x) for a,x in [(-5,0.5),(5,1.5)][:n])
        cases[*key,n,vf,sf] = (0 if 7 >= vf or signed >= sf else reject,
                                0 if 7 >= vf or base >= sf else reject,
                                0 if 7 >= vf or signed > sf else reject)
assert len(cases) == 960
for profile in [[],["--release"]]:
    cmd = "cargo test -q --offline --locked --manifest-path src/node115-fees/Cargo.toml --test spot_balance physical_account".split()
    output = subprocess.check_output(cmd+profile+["--","--nocapture"],text=True)
    seen = set()
    missing = strict = rejected = 0
    for line in output.splitlines():
        if line.startswith("G "):
            *fields, actual = map(int,line.split()[1:])
            key = tuple(fields)
            want, zero_scale, gt = cases[key]
            assert key not in seen and actual == want
            seen.add(key)
            missing += actual != zero_scale
            strict += actual != gt
            rejected += actual == reject
            print(line, want)
    assert seen == cases.keys() and missing and strict
    print(profile,len(seen),"matched",rejected,"rejected",missing,"zero scale changes",strict,"strict changes")
