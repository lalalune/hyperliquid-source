"""Static #115 withdrawal share oracle. Run at repository root after cargo build."""
import capstone
import hashlib
import math
import pathlib
import struct
import subprocess
import tempfile

binary = pathlib.Path("artifacts/node/115/hl-node").read_bytes()
digest = hashlib.sha256(binary).hexdigest()
assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-010 #115", digest, "capstone", capstone.__version__)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
md.detail = True
start, stop = 0x44ac379, 0x44ac4de
ins = {i.address: i for i in md.disasm(binary[start-4096:stop-4096], start)}
assert max(ins) + ins[max(ins)].size == stop
for addr, op in [(0x44ac37c,"cvtsi2sd"), (0x44ac381,"mulsd"), (0x44ac395,"and"),
                 (0x44ac398,"xorpd"), (0x44ac3a6,"cmp"), (0x44ac3b3,"jg"),
                 (0x44ac3ed,"cvttsd2si"), (0x44ac3fa,"cmova"), (0x44ac443,"jne"),
                 (0x44ac44c,"sub"), (0x44ac45d,"mulsd"), (0x44ac4cb,"cmovge"),
                 (0x44ac4d2,"sub")]:
    assert ins[addr].mnemonic == op
def imm(addr):
    return ins[addr].operands[-1].imm
def constant(addr):
    i = ins[addr]
    va = addr + i.size + i.operands[-1].mem.disp
    data = binary[va:va+8]
    print(hex(addr), hex(va), data.hex())
    return struct.unpack("<d", data)[0]

assert imm(0x44ac3b3) == 0x44ac3ea
mask, threshold = imm(0x44ac38b), imm(0x44ac39c)
lower, upper, last, ratio = map(constant, (0x44ac3b5,0x44ac3c3,0x44ac3f2,0x44ac45d))
floor = imm(0x44ac4c6)
assert imm(0x44ac4bf) == floor + 1

def bits(v):
    return struct.unpack("<Q", struct.pack("<d", v))[0]

def convert(v, limit=threshold):
    if bits(v) & mask > limit:
        return 0
    v = min(upper, max(lower, v))
    return mask if v > last else int(v)

assert convert(math.inf) == 0 and convert(math.inf, threshold+1) == mask
print("finite bound +1 mutant exposes infinity as INT_MAX")
def sat(n):
    return min(mask, max(-mask-1, n))

rows = []
for t in [-mask-1, -200000001, -2, 0, 1, 2, 200000001, 10000000000, mask]:
    for f in [-1.0, -0.5, 0.0, 0.1, 0.5, 1.0, last, upper,
              float.fromhex("0x1.fffffffffffffp1023"), math.inf, math.nan]:
        share = convert(float(t)*f)
        reserve = max(floor, convert(float(sat(t-share))*ratio))
        for leader, cap in [(False,share),(True,sat(share-reserve))]:
            rows.append(f'({t},{bits(f)},{str(leader).lower()},{max(0,cap)})')
with tempfile.TemporaryDirectory() as tmp:
    path = pathlib.Path(tmp)
    code = """fn main() {
        let cases: &[(i64,u64,bool,u64)] = &[ROWS];
        let mut failures = 0;
        for &(t,b,l,want) in cases {
            let f = f64::from_bits(b);
            let got = vaults::lifecycle::max_withdrawable_for_user(t,f,l);
            if got != want {
                println!("total={t} fraction={f:e} leader={l} got={got} expected={want}");
                failures += 1;
            }
        }
        println!("cases={} mismatches={failures}", cases.len());
        if failures != 0 { std::process::exit(1); }
    }"""
    (path/"check.rs").write_text(code.replace("ROWS", ",".join(rows)), encoding="utf-8")
    subprocess.run(["rustc","--edition=2021",str(path/"check.rs"),"-L","dependency=work/vault/debug/deps",
                    "--extern","vaults=work/vault/debug/libvaults.rlib","-o",str(path/"check")],check=True)
    raise SystemExit(subprocess.run([path/"check"]).returncode)
