"""Static RE-012 role table and row comparison, Linux x86-64."""
from pathlib import Path
import re
import struct
import sys

here = Path(__file__).resolve().parent
aux = here.parent / "info-api-role-aux-buffers"
sys.path.insert(0, str(aux))
from compare import run, sha, elf, frames, rel, cfi, record, section, edge, text

table, row, child = 0x4ecfce0, 0x4e511c0, 0x4e50d90
free = 0x64df4a0
record(frames, child, 0x4e50e33)
record(frames, 0x5a39fb0, 0x5a3a14e)
edge(0x5a3a120, "4989c6488dbb80020000e8", table)
edge(0x5a3a046, "e8", row)
edge(0x5a3a08a, "ff15", free)
edge(0x5a3a131, "4989c6488b3b488b7308e8", 0x5a47670)
edge(0x5a3a140, "4c89f7e8", 0x63f0a50)
edge(0x5a3a148, "ff15", 0x64df4c0)
edge(0x63f0a50, "ff25", 0x64ee178)
for addr, value in [(free, "635de30"), (0x64df4c0, "1680cab"), (0x64ee178, "_Unwind_Resume@GCC_3.0")]:
    line, = [s for s in rel.splitlines() if s.startswith(f"{addr:016x} ")]
    if not (value in line and ("JUMP_SLOT" if addr == 0x64ee178 else "RELATIVE") in line):
        raise AssertionError()
    print(line)

prefix = (aux/"aux.rs").read_text().split("#[no_mangle]")[0]
source = prefix + (here/"owner.rs").read_text()
print("assembled Rust sha256", sha(source.encode()))


def check(name, start, end, refs):
    target = text(start, end-start)
    body = section(obj, ".text."+name, out)
    print(hex(start), "target", sha(target), target.hex(), "raw", sha(body), body.hex())
    if not (len(body) == len(target)):
        raise AssertionError()
    symbol, = [s for s in symbols if s.endswith(" "+name)]
    if not (symbol.split()[1:4] == ["0000000000000000", str(len(body)), "FUNC"]):
        raise AssertionError()
    print(symbol)
    tf = record(frames, start, end)
    sf = record(run("readelf", "-wf", obj), 0, len(body))
    print(cfi(tf))
    if not (cfi(tf) == cfi(sf)):
        raise AssertionError()
    binds = [(8, ".text.")]
    if start == row:
        binds.append((17, ".gcc_except_table."))
        p = 0xca6ed8 + int(tf.split()[0], 16) + 17
        lsda = p + struct.unpack_from("<i", elf, p)[0]
        data = section(obj, ".gcc_except_table."+name, out)
        print("LSDA", hex(lsda), data.hex())
        if not (elf[p-1] == 4 and len(data) == 32 and data == elf[lsda:lsda+32]):
            raise AssertionError()
    else:
        if not (all("Augmentation data" not in f for f in (tf, sf))):
            raise AssertionError()
    for offset, kind in binds:
        line, = [s for s in reloc.splitlines() if s.endswith(" "+kind+name+" + 0")]
        print(line)
        if not (int(line.split()[0], 16) == int(sf.split()[0], 16)+offset):
            raise AssertionError()
    fields = reloc.split("'.rela.text."+name+"'")[1].split("\n\n")[0].splitlines()[2:]
    if not (len(fields) == len(refs)):
        raise AssertionError()
    placed = bytearray(body)
    for line, (offset, dest, pattern) in zip(fields, refs):
        print(line, "=>", hex(dest))
        at, _, kind, _, sym, sign, add = line.split()
        if not (int(at, 16) == offset and sign+add == "-4" and re.fullmatch(pattern, sym)):
            raise AssertionError()
        if not (kind == ("R_X86_64_GOTPCREL" if dest >= 0x6400000 else "R_X86_64_PLT32")):
            raise AssertionError()
        if not (not any(body[offset:offset+4])):
            raise AssertionError()
        struct.pack_into("<i", placed, offset, dest-4-start-offset)
    print("placed", sha(placed), placed.hex())
    print("raw/placed/total", *(sum(a == b for a,b in zip(x,target)) for x in (body,placed)),len(body))
    if not (placed == target):
        raise AssertionError()
    for i in range(len(body)):
        bad = placed.copy()
        bad[i] ^= 1
        if not (bad != target):
            raise AssertionError()
    print("rejected one flipped bit per byte", len(body))
    return body


runs = []
for root in map(Path, sys.argv[1:]):
    deps = root/"target/x86_64-unknown-linux-gnu/release/deps"
    lib, = deps.glob("libtikv_jemallocator-*.rlib")
    hb, = deps.glob("libhashbrown-*.rlib")
    print("lock", sha((root/"h/Cargo.lock").read_bytes()), lib.name, hb.name)
    out = root/"owner"
    out.mkdir(exist_ok=True)
    obj = out/"owner.o"
    src = out/"owner.rs"
    compiler = ("rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "-O",
                "-Ccodegen-units=1", "--emit=obj", "-L", f"dependency={deps}",
                "--extern", f"tikv_jemallocator={lib}")
    src.write_text(source)
    run(*compiler, src, "-o", obj)
    symbols = run("readelf", "-sW", obj).splitlines()
    reloc = run("readelf", "-rW", obj)
    drop, = [s.split()[-1] for s in symbols if " FUNC " in s and "Row" in s and "4drop" in s]
    a = check("release", table, 0x4ecfdc0,
              [(95, row, re.escape(".text."+drop)), (205, free, "_rjem_sdallocx")])
    b = check(drop, row, 0x4e5127c,
              [(i, free, "_rjem_sdallocx") for i in (25,50,75)] +
              [(i, child, r"\.text\._ZN5owner7dispose17h[0-9a-f]{16}E") for i in (108,143,170)] +
              [(178, 0x63f0a50, "_Unwind_Resume"), (184, 0x64df4c0, ".*16panic_in_cleanup")])
    runs.append((a,b))
    for before, after in [("std::collections", "hashbrown"), ("[u64; 3]", "[u64; 2]")]:
        src.write_text(source.replace(before, after))
        run(*compiler, "--extern", f"hashbrown={hb}", src, "-o", out/"negative.o")
        wrong = section(out/"negative.o", ".text.release", out)
        print("negative", after, len(wrong), sha(wrong), wrong.hex())
        if not (wrong != a and len(wrong) == len(a)):
            raise AssertionError()
    src.write_text(source)
if not (len(runs) == 2 and runs[0] == runs[1]):
    raise AssertionError()
