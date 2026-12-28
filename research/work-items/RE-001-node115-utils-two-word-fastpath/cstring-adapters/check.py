"""MIT. RE-001 #3929. No target execution. Run at project root."""
import json
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
prev = runpy.run_path(str(here.parent / "hard-link-relocations/rebuild.py"))
check, digest, run, target, pin, desc, msg = (
    prev[k] for k in "check digest run target pin desc msg".split())
V = [0x5c78aa0, 0x5c78b50, 0x5c78c10, 0x5c78cd0, 0x5c78d90, 0x5c78e40, 0x5c78ed0]
env, lookup = 0x5c81950, 0x5c81c00
anchor = V[3]
ctors = (0x141e540, 0x141e960)
free = 0x635de30


def build():
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        for f in ("main.rs", "Cargo.lock", "Cargo.toml"):
            shutil.copy(here / f, tmp)
        run("cargo", "+1.95.0", "rustc", "--offline", "--locked", "--release",
            "-j4", "--target-dir", "out", "--", "-Csave-temps", cwd=tmp)
        obj, = Path(tmp).glob("out/release/deps/audit_cstr-*.std-*.o.rcgu.o")
        data = obj.read_bytes()
        sections = {}
        for line in run("readelf", "-WS", obj).splitlines():
            m = re.match(r"\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+\w+\s+(\w+)\s+(\w+)", line)
            if m:
                name, off, size = m.groups()
                if name.startswith(".text.") and "run_with_cstr_allocating" in name or name in (
                        ".data.rel.ro."+desc, ".rodata."+msg):
                    start = int(off, 16)
                    sections[name] = (data[start:start+int(size, 16)], [])
        for line in run("readelf", "-Wr", obj).splitlines():
            if line.startswith("Relocation section"):
                key = line.split("'")[1].removeprefix(".rela")
            elif re.match("^[0-9a-f]{16} ", line) and key in sections:
                off, _, kind, _, name, sign, val = line.split()
                sections[key][1].append((int(off, 16), kind, name, int(sign+val, 16)))
        for line in run("readelf", "-Ws", obj).splitlines():
            if " FUNC " in line and "run_with_cstr_allocating" in line:
                _, off, size, *_, sym = line.split()
                raw, _ = sections[".text.unlikely."+sym]
                check(int(off, 16) == 0 and len(raw) == int(size), "function")
        return sections


def extents(w):
    pending = set(w)
    with subprocess.Popen(["readelf", "-wf", target], stdout=subprocess.PIPE) as proc:
        for line in proc.stdout:
            if b" FDE " in line and b"pc=" in line:
                a, z = (int(x, 16) for x in line.split(b"pc=")[1].split(b".."))
                if a in w:
                    check(z == w[a]["end"], "end")
                    pending.remove(a)
                    print(line.decode().strip())
    check(proc.returncode == 0 and not pending, "FDEs")


def main():
    b = target.read_bytes()
    check(digest(b) == pin, "target")
    print(pin, run("rustc", "+1.95.0", "--version").strip())
    w = {x["start"]: x for x in json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
         if x["start"] in (*V, *ctors, env, lookup, free)}
    extents(w)
    first = build()
    check(first == build(), "repeat")
    print("two builds identical")
    compare(b, w, first)


def compare(b, w, obj):
    home = here.parent.parent
    census = home / "RE-002-node115-thinlto-std-vendor-census"
    records = {x["start"]: x for x in json.loads((census/"census.json").read_text(encoding="utf-8"))["records"]}
    old = home / "RE-002-node115-thinlto-constant-references"
    partial = json.loads((old/"linked-comparison.json").read_text(encoding="utf-8"))["records"]
    def native(a):
        code = b[a-4096:w[a]["end"]-4096]
        check(digest(code) == w[a]["target_body_sha256"], "target body")
        return code

    def slot(a):
        s, = [p for p, k, v in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0])
              if k == 8 and v == a]
        print("RELATIVE", hex(s), hex(a))
        return s

    check(len(native(ctors[0])) == len(native(ctors[1])) == 378 and "_rjem_sdallocx" in w[free]["label"], "anchors")
    wrong, right = map(slot, ctors)
    binds = prev["place"](b, obj)
    binds["_rjem_sdallocx"] = slot(free)
    opendir, = [int(l.split()[0], 16) for l in run("readelf", "-Wr", target).splitlines()
                if "R_X86_64_GLOB_DAT" in l and " opendir@" in l]
    binds["opendir"] = opendir
    resume, = re.findall(r"^([0-9a-f]+) <_Unwind_Resume@plt>:", run("objdump", "-d", "-j", ".plt", target), re.M)
    binds["_Unwind_Resume"] = int(resume, 16)
    for a in (env, lookup):
        symbol = w[a]["label"].split()[-1]
        binds[(".text." if a == lookup else "")+symbol] = a
    # Disjoint FileAttr caller selects one of the two constructor templates.
    sym = records[anchor]["symbol"]
    name = ".text.unlikely."+sym
    off, kind, ctor, add = obj[name][1][0]
    check("CString3newRSh" in ctor and kind == "R_X86_64_GOTPCREL" and add == -4, "overload")
    code = native(anchor)
    check(code[off-2:off] == b"\xff\x15" and anchor+off+4+struct.unpack_from("<i", code, off)[0] == right, "witness")
    binds[ctor] = right
    print("witness", hex(anchor+off-2), code[off-2:off+4].hex(), hex(right))
    for a in V:
        r = records[a]
        raw, fields = obj[".text.unlikely."+r["symbol"]]
        check(digest(raw) == r["source_body_sha256"] and len(fields) == len(r["relocations"]), "compiler")
        print(hex(a), r["symbol"], raw.hex())
        out = bytearray(raw)
        for (off, kind, sym, add), rec in zip(fields, r["relocations"]):
            check((off, add, kind) == (rec["offset"], -4, "R_X86_64_"+{2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[rec["kind"]])
                  and rec["addend"] == add and out[off:off+4] == bytes(4), "field")
            struct.pack_into("<i", out, off, binds[sym]+add-a-off)
            print(off, kind, sym, add, hex(binds[sym]))
        check(out == native(a), "full body")
        if a == anchor:
            continue
        p, = [p for p in partial if p["start"] == a]
        i = p["source_offset"]
        prior = (old/"linked-code.bin").read_bytes()[i:i+len(out)]
        check(digest(prior) == p["source_body_sha256"], "baseline")
        diff = [j for j, x in enumerate(prior) if out[j] != x]
        print(p["id"], "prior differences", diff, "equal", len(out), digest(out), out.hex())
        for off, _, sym, add in fields:
            bad = out.copy()
            struct.pack_into("<i", bad, off, (wrong if sym == ctor else binds[sym]+1)+add-a-off)
            check(bad != native(a), "bad placement")
        check(fields[0][2] == ctor and bytes([out[0]^1])+out[1:] != native(a), "opcode")
        print("rejected alternate constructor, other placements +1 individually and opcode flip")


if __name__ == "__main__":
    main()
