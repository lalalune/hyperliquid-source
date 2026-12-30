"""RE-001 #3929. MIT. Static ELF comparisons only."""
import json
import re
import runpy
import struct
import subprocess
import tempfile
from pathlib import Path

here = Path(__file__).resolve().parent
common = runpy.run_path(str(here.parent / "cstring-adapters/check.py"))
check, digest, run, target, pin, extents = (
    common[k] for k in "check digest run target pin extents".split())
reader, writer, spawn = 0x5c81950, 0x5c80b30, 0x5c84a40
helpers = (0x5c84640, 0x5c847a0, 0x5c844a0, 0x6355830, 0x141e264, 0x1680cab)
lockname = "_RNvNtNtNtCsjrHSEGnQ3l9_3std3sys3env4unix8ENV_LOCK"


def section(obj, symbol):
    key = ".text."+symbol
    lines = run("readelf", "-WS", obj).splitlines()
    row, = [l.split("]")[1].split() for l in lines if "] "+key+" " in l]
    start, size = (int(x, 16) for x in row[3:5])
    raw = obj.read_bytes()[start:start+size]
    fields = []
    active = False
    for line in run("readelf", "-Wr", obj).splitlines():
        if line.startswith("Relocation section"):
            active = line.split("'")[1] == ".rela"+key
        elif active and re.match("^[0-9a-f]{16} ", line):
            off, _, kind, _, name, sign, val = line.split()
            fields.append((int(off, 16), kind, name, int(sign+val, 16)))
    return raw, fields


def witness(dynamic, native):
    # A third, separate FDE. Its operands never enter either linked body.
    start = 0x5c85ed9
    raw = native[start-spawn:start-spawn+47]
    sites = [(2, b"\x8b\x05"), (24, b"\xf0\x0f\xb1\x0d"),
             (37, b"\x0f\xb6\x05"), (43, b"\xff\x15")]
    values = []
    for off, op in sites:
        check(raw[off-len(op):off] == op, "spawn opcode")
        values.append(start+off+4+struct.unpack_from("<i", raw, off)[0])
    base, again, flag, fork = values
    check(base == again and flag == base+8 and dynamic["fork"] == fork, "spawn layout")
    check(0x64ffe40 <= base <= 0x64ffe40+0x228ae4-12 and base % 4 == 0, "bss")
    print("Command::spawn", hex(start), raw.hex(), list(map(hex, values)))
    return base


def main():
    b = target.read_bytes()
    check(digest(b) == pin, "target")
    print(pin, run("rustc", "+1.95.0", "--version").strip())
    w = {x["start"]: x for x in json.loads(Path("research/byte-windows.json").read_text(encoding="utf-8"))["windows"]
         if x["start"] in (reader, writer, spawn, *helpers)}
    extents(w)
    def native(a):
        out = b[a-4096:w[a]["end"]-4096]
        check(digest(out) == w[a]["target_body_sha256"], "body")
        return out

    bindings = {}
    for line in run("readelf", "-Wr", target).splitlines():
        if "R_X86_64_GLOB_DAT" in line:
            parts = line.split()
            bindings[parts[4].split("@")[0]] = int(parts[0], 16)
    base = witness(bindings, native(spawn))
    bindings[lockname] = base
    rel = {s: a for s, k, a in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0]) if k == 8}
    for a in helpers:
        slot, = [s for s in rel if rel[s] == a]
        bindings[w[a]["label"].split()[-1]] = slot
    home = here.parent.parent
    report = (home/"RE-002-node115-tracing-subscriber-link/linked-comparison.json").read_bytes()
    check(digest(report) == "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5", "panic input")
    p = json.loads(report)["panic"]
    check(rel[p["counter"]] == p["bss"] and rel[p["tls_got"]] == p["tls"], "panic slots")
    prefix = "_RNvNtNtCsjrHSEGnQ3l9_3std9panicking11panic_count"
    bindings[prefix+"18GLOBAL_PANIC_COUNT"] = p["counter"]
    bindings[prefix+"17is_zero_slow_path"] = p["tls_got"]
    resume, = re.findall(r"^([0-9a-f]+) <_Unwind_Resume@plt>:", run("objdump", "-d", "-j", ".plt", target), re.M)
    bindings["_Unwind_Resume"] = int(resume, 16)
    lib = Path(run("rustc", "+1.95.0", "--print", "target-libdir").strip())
    rlib, = lib.glob("libstd-*.rlib")
    print(rlib.name, digest(rlib.read_bytes()))
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        obj = Path(tmp)/"std.o"
        obj.write_bytes(subprocess.check_output(["ar", "p", rlib, rlib.stem[3:]+".std.e28293b1aa0f68bd-cgu.0.rcgu.o"]))
        _, refs = section(obj, w[spawn]["label"].split()[-1].split(".llvm")[0])
        check([(o, n, v) for o, _, n, v in refs if 0x327 <= o < 0x356] ==
              [(o, ".bss."+lockname, v) for o,v in [(0x329,-4),(0x33f,-4),(0x34c,4)]]+
              [(0x352, "fork", -4)], "source witness")
        data = {writer: section(obj, w[writer]["label"].split()[-1])}
    builds = []
    for path in ("work/audit-env-a", "work/audit-env-b"):
        obj, = Path(path).glob("release/deps/audit_cstr-*.std-*.o.rcgu.o")
        check(any(" 12 OBJECT " in l and lockname in l for l in run("readelf", "-Ws", obj).splitlines()), "lock")
        builds.append(section(obj, w[reader]["label"].split()[-1]))
    check(builds[0] == builds[1], "repeat")
    data[reader] = builds[0]
    for a, (raw, fields) in data.items():
        family = "std-census" if a == writer else "thinlto-std-vendor-census"
        census = home/("RE-002-node115-"+family)/"census.json"
        row, = [x for x in json.loads(census.read_text(encoding="utf-8"))["records"] if x["start"] == a]
        check(digest(raw) == row["source_body_sha256"], "compiler")
        expected = native(a)
        print(hex(a), "compiler", raw.hex())
        out = bytearray(raw)
        check(len(fields) == (13 if a == writer else 18), "fields")
        for off, kind, sym, add in fields:
            key = sym.removeprefix(".bss.").split(".llvm.")[0]
            typ = "PC32" if key == lockname else "PLT32" if key == "_Unwind_Resume" else "GOTPCREL"
            check(kind == "R_X86_64_"+typ and out[off:off+4] == bytes(4), "field")
            dest = bindings[key]
            struct.pack_into("<i", out, off, dest+add-a-off)
            print(off, kind, sym, add, hex(dest))
        check(out == expected, "full comparison")
        prior = raw
        if a == reader:
            old = home/"RE-002-node115-thinlto-constant-references"
            rec = json.loads((old/"linked-comparison.json").read_text(encoding="utf-8"))["records"][108]
            i = rec["source_offset"]
            prior = (old/"linked-code.bin").read_bytes()[i:i+len(raw)]
            check(digest(prior) == rec["source_body_sha256"], "prior")
        diff = [j for j, c in enumerate(prior) if c != expected[j]]
        print(w[a]["id"], "prior differences", diff, "equal", len(out), digest(out), out.hex())
        for off, _, sym, _ in fields:
            bad = out.copy()
            delta = 8 if lockname in sym else 1
            struct.pack_into("<i", bad, off, struct.unpack_from("<i", out, off)[0]+delta)
            check(bad != expected, "shift")
        check(bytes([out[0]^1])+out[1:] != expected, "opcode")
        print("rejected lock +8, other destinations +1 separately and first opcode flip")


if __name__ == "__main__":
    main()
