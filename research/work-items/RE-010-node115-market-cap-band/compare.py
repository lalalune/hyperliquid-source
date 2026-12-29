"""RE-010 #3914: compare probe.rs builds with node #115 0x38bcaa0..0x38bcb74. Static only."""
import hashlib, re, struct, subprocess, sys
from pathlib import Path
D = Path(__file__).resolve().parent
ELF = Path(sys.argv[1]); W = Path(sys.argv[2]); W.mkdir(parents=True, exist_ok=True)
B = ELF.read_bytes()
assert hashlib.sha256(B).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, SIZE = 0x38bcaa0, 0xd4
def at(va, n):
    off = va - 0x1419300 + 0x1418300
    return B[off:off + n]
T = at(START, SIZE)
assert at(START + SIZE, 12) == b"\xcc" * 12, "int3 padding to next FDE 0x38bcb80"
RUSTC = ["rustc", "+1.95.0", "--edition=2021", "--crate-type=rlib", "--crate-name=probe",
         "-C", "opt-level=3", "-C", "overflow-checks=yes"]
def run(*a): return subprocess.run(a, check=True, capture_output=True, text=True).stdout
def body(obj):
    nm = [l.split() for l in run("nm", "-S", obj).splitlines() if "market_cap_in_band" in l and " T " in l][0]
    size = int(nm[1], 16)
    sec = [l.split() for l in run("objdump", "-h", obj).splitlines() if len(l.split()) > 6 and "market_cap_in_band" in l]
    if sec:
        off = int(sec[0][5], 16)
    else:
        sec = [l.split() for l in run("objdump", "-h", obj).splitlines() if len(l.split()) > 6 and l.split()[1] == ".text"]
        off = int(sec[0][5], 16) + int(nm[0], 16)
    return Path(obj).read_bytes()[off:off + size]
def relocs(obj):
    nm = [l.split() for l in run("nm", "-S", obj).splitlines() if "market_cap_in_band" in l and " T " in l][0]
    lo, hi = int(nm[0], 16), int(nm[0], 16) + int(nm[1], 16)
    out, cur = [], False
    for l in run("readelf", "-rW", obj).splitlines():
        if l.startswith("Relocation section"):
            name = l.split()[2].strip("\x27")
            cur = "market_cap_in_band" in name or name == ".rela.text"
            continue
        p = l.split()
        if cur and len(p) >= 5 and re.fullmatch(r"[0-9a-f]{16}", p[0]):
            m = re.match(r"(\S+) ([+-]) ([0-9a-f]+)$", " ".join(p[4:]))
            if not lo <= int(p[0], 16) < hi:
                continue
            out.append((int(p[0], 16) - lo, p[2], m.group(1), int(m.group(3), 16) * (1 if m.group(2) == "+" else -1)))
    return out
direct = W / "direct.o"
run(*RUSTC, "--emit=obj", "-o", str(direct), str(D / "probe.rs"))
db = body(str(direct))
prefix = next((i for i, (a, b) in enumerate(zip(db, T)) if a != b), min(len(db), SIZE))
print("rustc 1.95.0 object: %d B vs target %d B, raw-equal prefix %d B" % (len(db), SIZE, prefix))
ll = W / "probe.ll"
run(*RUSTC, "--emit=llvm-ir", "-o", str(ll), str(D / "probe.rs"))
ir = ll.read_text(encoding="utf-8")
lines = ir.splitlines()
i0 = next(i for i, l in enumerate(lines) if l.startswith("define") and "market_cap_in_band" in l)
i1 = next(i for i in range(i0, len(lines)) if lines[i] == "}")
fn = lines[i0:i1]
meta = dict(re.findall(r"^(!\d+) = ![{]!\"branch_weights\", !\"expected\", (i32 \d+, i32 \d+)[}]$", ir, re.M))
weighted = [(i, l) for i, l in enumerate(fn) if ", !prof !" in l and l.rsplit(" ", 1)[1] in meta]
summary = [meta[l.rsplit(" ", 1)[1]] for _, l in weighted]
print("expected branch weights in fn:", summary)
likely = [(i, l) for i, l in weighted if meta[l.rsplit(" ", 1)[1]] == "i32 2000, i32 1"]
assert len(likely) == 1, "exactly one likely-weighted branch"
i, line = likely[0]
assert "load atomic i32" in fn[i - 2] and "LAZY" in fn[i - 2] and "i64 24" in fn[i - 2], fn[i - 2]
print("removed weight from the Once fast-path branch:", line.strip())
lines[i0 + i] = line.rsplit(", !prof ", 1)[0]
edited = W / "probe-once-unweighted.ll"
edited.write_text("\n".join(lines) + "\n", encoding="utf-8")
obj = W / "probe-once-unweighted.o"
run("llc-22", "-O3", "-relocation-model=pic", "-filetype=obj", str(edited), "-o", str(obj))
eb = body(str(obj))
assert len(eb) == SIZE, len(eb)
rl = relocs(str(obj))
base = {".data": 0x64f01c0, ".data.rel.ro": 0x63fe250}
mask = set()
for off, kind, sym, add in rl:
    mask.update(range(off, off + 4))
    dest = START + off + 4 + struct.unpack("<i", T[off:off + 4])[0]
    if kind == "R_X86_64_PC32":
        want = base[sym] + add + 4
    else:
        assert kind == "R_X86_64_GOTPCRELX" and "Once4call" in sym, (kind, sym)
        want = 0x64df9f0
    assert dest == want, (hex(off), hex(dest), hex(want))
    print("  reloc +0x%02x %-18s %s %+d -> 0x%x" % (off, kind, "Once::call" if "Once4call" in sym else sym, add, dest))
diff = [k for k in range(SIZE) if eb[k] != T[k]]
outside = [k for k in diff if k not in mask]
print("once-unweighted llc-22 object: %d B, %d/%d raw-equal, %d relocation fields, %d differing bytes outside them"
      % (len(eb), SIZE - len(diff), SIZE, len(rl), len(outside)))
assert not outside and len(rl) == 6
