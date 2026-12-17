import subprocess, sys, re, struct, hashlib
obj, sym, start, end = sys.argv[1], sys.argv[2], int(sys.argv[3], 16), int(sys.argv[4], 16)
BIN = str(__import__("pathlib").Path(__file__).resolve().parents[3] / "artifacts/node/115/hl-node")
def run(*a):
    return subprocess.run(a, capture_output=True, text=True, check=True).stdout
secs = run("readelf", "-SW", obj)
cands = [l for l in run("nm", "-S", "--defined-only", obj).splitlines() if sym in l and " t " in l.lower()]
assert cands, "no symbol"
name = cands[0].split()[-1]
size = int(cands[0].split()[1], 16)
sec = ".text." + name
tmp = __import__("tempfile").mktemp(suffix=".bin")
subprocess.run(["objcopy", "-O", "binary", "--only-section=" + sec, obj, tmp], check=True)
built = open(tmp, "rb").read()[:size]
relocs = []
cur = None
for l in run("readelf", "-rW", obj).splitlines():
    m = re.match(r"Relocation section .\.rela(\S+). ", l)
    if m:
        cur = m.group(1).rstrip("\x27")
        continue
    if cur == sec:
        p = l.split()
        if len(p) >= 4 and re.match(r"^[0-9a-f]{16}$", p[0]):
            relocs.append((int(p[0], 16), p[2], " ".join(p[4:])))
tx = [l for l in run("readelf", "-SW", BIN).splitlines() if " .text " in l][0].split()
i = tx.index(".text")
va, off = int(tx[i + 2], 16), int(tx[i + 3], 16)
with open(BIN, "rb") as f:
    f.seek(start - va + off)
    target = f.read(end - start)
print("sym", name)
print("built", len(built), "target", len(target))
mask = set()
for o, t, s in relocs:
    mask.update(range(o, o + 4))
    tv = struct.unpack_from("<i", target, o)[0] if o + 4 <= len(target) else None
    dest = start + o + 4 + tv if tv is not None else None
    print(f"  reloc +{o:#x} {t} {s} -> target dest {dest:#x}" if dest is not None else f"  reloc {o} {t} {s}")
n = min(len(built), len(target))
raw = sum(1 for k in range(n) if built[k] == target[k])
diff = [k for k in range(n) if built[k] != target[k] and k not in mask]
print("raw equal", raw, "of", len(target), "non-reloc diffs", len(diff), "first", [hex(d) for d in diff[:12]])
first = diff[0] if diff else None
print("first non-relocation difference", hex(first) if first is not None else None)
print("built bytes before it equal modulo relocation fields", first if first is not None else n)
print("target sha", hashlib.sha256(target).hexdigest())
print("built sha", hashlib.sha256(built).hexdigest())
