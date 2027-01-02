"""Run from repo root. Compiles Rust and reads ELF files; executes nothing captured."""
import hashlib
from pathlib import Path
import struct
import subprocess as sp
import tempfile

B = Path("artifacts/node/115/hl-node")
S = Path("src/node115-l1-block-number-precompile")
PIN = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38e3b40, 0x38e3ced
FIELDS = [
    (0x6c, "GOTPCREL", "_rjem_malloc", 0x64df480, 0x6355830),
    (0x83, "GOTPCREL", "_rjem_malloc", 0x64df480, 0x6355830),
    (0xbb, "GOTPCREL", "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (0xcc, "GOTPCREL", "PROMOTABLE_ODD_VTABLE", 0x64df8c8, 0x64040c0),
    (0xd4, "GOTPCREL", "PROMOTABLE_EVEN_VTABLE", 0x64df8c0, 0x64040e8),
    (0x122, "GOTPCREL", "promotable_even_drop", 0x64e1ad0, 0x161c4c0),
    (0x15a, "GOTPCREL", "promotable_odd_drop", 0x64e1ac8, 0x161c3f0),
    (0x17c, "GOTPCREL", "raw_vec12handle_error", 0x64df498, 0x141e264),
    (0x18c, "GOTPCREL", "raw_vec12handle_error", 0x64df498, 0x141e264),
    (0x1a1, "GOTPCREL", "_rjem_sdallocx", 0x64df4a0, 0x635de30),
    (0x1a9, "PLT32", "_Unwind_Resume", 0x63f0a50, None),
]


def run(*args, **kw):
    return sp.check_output(args, text=True, **kw)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def target():
    image = B.read_bytes()
    assert digest(image) == PIN
    print("node115", PIN)
    for cmd in ["rustc", "cargo", "readelf", "objcopy", "objdump"]:
        print(run(cmd, "--version").splitlines()[0])
    assert "1.95.0" in run("rustc", "-V")
    frames = run("readelf", "-wf", B)
    line, = [x for x in frames.splitlines() if f"pc={START:016x}..{END:016x}" in x]
    print(line)
    relas = {}
    for x in run("readelf", "-rW", B).splitlines():
        f = x.split()
        if len(f) == 4 and f[2] == "R_X86_64_RELATIVE":
            relas[int(f[0], 16)] = int(f[3], 16)
    assert relas[0x646e638] == START
    print("read precompile table record 0x646e638 -> RELATIVE", hex(START))
    for _, kind, name, slot, dest in FIELDS:
        if kind == "GOTPCREL":
            assert relas[slot] == dest, name
            print(f"slot {slot:#x} -> {dest:#x} {name}")
    for vtable, drop in [(0x64040c0, 0x161c3f0), (0x64040e8, 0x161c4c0)]:
        assert relas[vtable + 0x20] == drop
        print(f"vtable {vtable:#x}+0x20 drop -> {drop:#x}")
    for dest in sorted({f[4] for f in FIELDS if f[4]} - {0x64040c0, 0x64040e8}):
        assert f"pc={dest:016x}.." in frames, hex(dest)
    print("all code destinations are FDE starts")
    plt = run("objdump", "-d", "--start-address=0x38e3ce8", "--stop-address=0x38e3ced", B)
    assert "call" in plt and "63f0a50 <_Unwind_Resume@plt>" in plt
    print(run("objdump", "-Mintel", "-d", f"--start-address={START}", f"--stop-address={END}", B))
    return image[START - 0x1000:END - 0x1000]


def build(folder):
    run("cargo", "rustc", "--release", "--offline", "--locked", "--lib", "--crate-type",
        "cdylib", "--manifest-path", str(S / "Cargo.toml"), "--target-dir", str(folder),
        "--", "-C", "save-temps", stderr=sp.DEVNULL)
    obj, = sorted((folder / "release/deps").glob(
        "node115_l1_block_number_precompile.node115_l1_block_number_precompile.*-cgu.0.rcgu.o"))
    line, = [x for x in run("nm", "-S", obj).splitlines() if "15l1_block_number17h" in x]
    _, size, kind, symbol = line.split()
    section = ".text." + symbol
    raw = folder / "raw"
    run("objcopy", "--dump-section", f"{section}={raw}", obj)
    data = raw.read_bytes()
    assert kind == "t" and len(data) == int(size, 16)
    rel = [x.split() for x in run("objdump", "-r", "-j", section, obj).splitlines() if "R_X86" in x]
    print(symbol, len(data), digest(data), *(" ".join(r) for r in rel), sep="\n")
    return data, rel


def place(raw, dests):
    out = bytearray(raw)
    for (offset, _, _, _, _), dest in zip(FIELDS, dests, strict=True):
        assert out[offset:offset + 4] == bytes(4)
        struct.pack_into("<i", out, offset, dest - (START + offset + 4))
    return bytes(out)


def main():
    expected = target()
    print("target sha256", digest(expected))
    for _ in range(2):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            raw, rel = build(Path(tmp))
            assert len(raw) == len(expected) == 429
            assert len(rel) == len(FIELDS)
            for row, (offset, kind, name, _, _) in zip(rel, FIELDS, strict=True):
                assert int(row[0], 16) == offset and row[1] == "R_X86_64_" + kind
                assert name in row[2] and row[2].endswith("-0x0000000000000004")
            diff = [i for i in range(len(raw)) if raw[i] != expected[i]]
            fields = {o + k for o, *_ in FIELDS for k in range(4)}
            assert set(diff) == fields
            print("raw unequal bytes", len(diff), "all inside the 11 relocation fields")
            slots = [f[3] for f in FIELDS]
            placed = place(raw, slots)
            assert placed == expected
            for i in range(len(placed)):
                bad = bytearray(placed)
                bad[i] ^= 1
                assert bytes(bad) != expected
            assert placed[:-1] != expected and placed + b"\0" != expected
            for i in range(len(slots)):
                wrong = slots.copy()
                wrong[i] += 8
                assert place(raw, wrong) != expected
            print("385/429 raw, 429/429 placed", digest(placed),
                  "single-bit 429, extent 2, shifted slots 11 rejected")


if __name__ == "__main__":
    main()
