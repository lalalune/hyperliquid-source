"""RE-012 static Linux x86-64 comparison. Only relocatable objects are built."""
from pathlib import Path
import hashlib
import re
import struct
import subprocess
import sys


def run(*args):
    return subprocess.check_output(args, text=True)


def sha(data):
    return hashlib.sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node")
elf = node.read_bytes()
assert __debug__ and sha(elf) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
print("RE-012 info-api #115", sha(elf), sys.version.split()[0])
print(run("rustc", "+1.95.0", "-Vv").strip(), run("readelf", "--version").splitlines()[0])
frames = run("readelf", "-wf", node)
rel = run("readelf", "-rW", node)


def text(va, length):
    return elf[va-4096:va-4096+length]


def record(frames, start, end):
    key = f"pc={start:016x}..{end:016x}"
    row, = [r for r in frames.split("\n\n") if key in r]
    print(row.splitlines()[0])
    return row


def cfi(row):
    return [x.split(" to ")[0] for x in row.splitlines() if "DW_CFA" in x and "nop" not in x]


def edge(va, prefix, dest):
    code = text(va, len(bytes.fromhex(prefix))+4)
    assert code[:-4].hex() == prefix and va+len(code)+int.from_bytes(code[-4:], "little", signed=True) == dest
    print(hex(va), code.hex(), "->", hex(dest))


def section(obj, name, out):
    path = out / "section"
    run("objcopy", "--dump-section", f"{name}={path}", obj, out/"copy.o")
    data = path.read_bytes()
    path.unlink()
    return data


def compare(src, base, end, expected, mutation):
    target = text(base, end-base)
    fde = record(frames, base, end)
    p = 0xca6ed8 + int(fde.split()[0], 16) + 17
    assert elf[p-1] == 4
    lsda = p + struct.unpack_from("<i", elf, p)[0]
    assert 0x16c2c0 <= lsda < 0x4303f4
    print("target", sha(target), target.hex(), "CFI", cfi(fde))
    edge(0x63f0a50, "ff25", 0x64ee178)
    for slot, value in [(0x64df4a0, "635de30"), (0x64df4c0, "1680cab"), (0x64ee178, "_Unwind_Resume@GCC_3.0")]:
        line, = [r for r in rel.splitlines() if r.startswith(f"{slot:016x} ")]
        assert value in line and ("JUMP_SLOT" if slot == 0x64ee178 else "RELATIVE") in line
        print(line)
    results = []
    for root in map(Path, sys.argv[1:]):
        deps = root/"target/x86_64-unknown-linux-gnu/release/deps"
        lib, = deps.glob("libtikv_jemallocator-*.rlib")
        print("lock", sha((root/"h/Cargo.lock").read_bytes()), lib.name)
        out = root/src.stem
        out.mkdir(exist_ok=True)
        obj = out/"release.o"
        compiler = ("rustc", "+1.95.0", "--edition=2021", "--crate-type=bin", "-O",
            "-Ccodegen-units=1", "--emit=obj", "-L", f"dependency={deps}",
            "--extern", f"tikv_jemallocator={lib}")
        run(*compiler, src, "-o", obj)
        body = section(obj, ".text.release", out)
        table = section(obj, ".gcc_except_table.release", out)
        print("raw", sha(body), body.hex(), "LSDA", hex(lsda), table.hex())
        assert len(body) == len(target) and table == elf[lsda:lsda+len(table)]
        sym, = [s for s in run("readelf", "-sW", obj).splitlines() if s.endswith(" release")]
        assert sym.split()[1:4] == ["0000000000000000", str(len(body)), "FUNC"]
        print(sym)
        rows = run("readelf", "-rW", obj)
        sf = record(run("readelf", "-wf", obj), 0, len(body))
        off = int(sf.split()[0], 16)
        for delta, name in [(8, ".text.release"), (17, ".gcc_except_table.release")]:
            row, = [r for r in rows.splitlines() if r.endswith(" "+name+" + 0")]
            assert int(row.split()[0], 16) == off+delta
            print(row)
        assert cfi(sf) == cfi(fde)
        fields = rows.split("'.rela.text.release'")[1].split("\n\n")[0].splitlines()[2:]
        assert len(fields) == len(expected)
        placed = bytearray(body)
        for line, (at, symbol, dest) in zip(fields, expected):
            offset, _, kind, _, name, sign, addend = line.split()
            print(line, "=>", hex(dest))
            assert int(offset, 16) == at and re.fullmatch(symbol, name)
            assert kind == ("R_X86_64_GOTPCREL" if dest >= 0x6400000 else "R_X86_64_PLT32")
            assert sign+addend == "-4" and not any(body[at:at+4])
            struct.pack_into("<i", placed, at, dest-4-base-at)
        print("placed", sha(placed), placed.hex())
        print("equal raw/placed/total", sum(a==b for a,b in zip(body,target)),
              sum(a==b for a,b in zip(placed,target)), len(target))
        assert placed == target
        for at, _, _ in expected:
            bad = placed.copy()
            struct.pack_into("<i", bad, at, struct.unpack_from("<i", bad, at)[0]+1)
            assert bad != target
        for i in range(len(body)):
            bad = placed.copy()
            bad[i] ^= 1
            assert bad != target
        print("rejected shifted references", len(fields), "single bit changes", len(body))
        changed = out/src.name
        original, replacement = mutation
        assert src.read_text(encoding="utf-8").count(original) == 1
        changed.write_text(src.read_text(encoding="utf-8").replace(original, replacement), encoding="utf-8")
        run(*compiler, changed, "-o", out/"negative.o")
        wrong = section(out/"negative.o", ".text.release", out)
        assert wrong != body
        print("negative", mutation, len(wrong), sha(wrong), "first difference",
              next((i for i,(a,b) in enumerate(zip(body,wrong)) if a!=b), min(len(wrong),len(body))))
        results.append((body,table))
    assert len(results) == 2 and results[0] == results[1]


if __name__ == "__main__":
    record(frames, 0x5a8bec0, 0x5a8c0e8)
    record(frames, 0x5a39fb0, 0x5a3a14e)
    record(frames, 0x5a4d200, 0x5a4d368)
    for va in [0x5a8bf49, 0x5a8c07e]:
        edge(va, "488dbb68010000e8", 0x5a39fb0)
        edge(va+12, "488dbb10040000e8", 0x5a39fb0)
    edge(0x5a39fbe, "4883c718e8", 0x5a50170)
    compare(Path(__file__).with_name("aux.rs"), 0x5a50170, 0x5a5022c,
            [(i, "_rjem_sdallocx", 0x64df4a0) for i in (25,50,75)] +
            [(i, r"\.text\._ZN3aux7dispose17h[0-9a-f]{16}E", 0x5a4d200) for i in (108,143,170)] +
            [(178, "_Unwind_Resume", 0x63f0a50), (184, ".*16panic_in_cleanup", 0x64df4c0)],
            ("b: Vec<u64>", "b: Vec<u32>"))
