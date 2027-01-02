"""Verify the actual foldhash archive linked by the physical rollback build."""
import importlib.util
from pathlib import Path
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

base = 0x1770b40
expected = r.target(base, base+82, [(base+9, 0x1770ba0)])
image = r.B.read_bytes()
frames = r.run("readelf", "-wf", r.B)
for span in ["5be3400..0000000005be3b49", "1770ba0..0000000001770c98"]:
    line, = [x for x in frames.splitlines() if "pc=000000000"+span in x]
    print(line)
for a, b in [(0x5be37b7, 0x5be3857), (0x5be388f, 0x5be3892),
             (0x5be3907, 0x5be390c), (0x5be3b0e, 0x5be3b25)]:
    print(r.run("objdump", "-d", "-Mintel", f"--start-address={a}", f"--stop-address={b}", r.B))


def code(va, n):
    return image[va-4096:va-4096+n]


def rip(end):
    return end + struct.unpack("<i", code(end-4, 4))[0]


storage = 0x64dfa78
assert rip(0x5be384a) == rip(0x1770b55) == rip(0x1770bd3) == storage
assert rip(0x5be3857) == 0x5be3b0e and rip(0x5be3b25) == 0x5be3857
assert rip(0x5be3b1a) == 0x64e22e8
relas = r.run("readelf", "-rW", r.B).splitlines()
for slot, dest in [(storage, 0x64ffe90), (0x64e22e8, base)]:
    row, = [x for x in relas if x.startswith(f"{slot:016x} ")]
    assert row.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    print(row)
assert code(0x5be3b0e, 6) == bytes.fromhex("4889d34989c5")
assert code(0x5be3b1a, 6) == bytes.fromhex("4c89e84889da")
assert code(0x5be388f, 3) == bytes.fromhex("4831c2")
assert code(0x5be3907, 5) == bytes.fromhex("48895401f8")


def place(raw, generator, global_slot):
    out = bytearray(raw)
    for offset, dest in [(10, generator), (17, global_slot)]:
        assert raw[offset:offset+4] == bytes(4)
        struct.pack_into("<i", out, offset, dest-base-offset-4)
    return out


for _ in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        wrapper, rel, _ = r.build(folder, "rollback_transient_record")
        deps = folder/"release/deps"
        archive, = sorted(deps.glob("libfoldhash-*.rlib"))
        member, = [x for x in r.run("ar", "t", archive).splitlines() if x.endswith(".o")]
        obj = folder/"fold.o"
        obj.write_bytes(r.sp.check_output(["ar", "p", archive, member]))
        symbols = r.run("nm", "-S", obj).splitlines()
        for offset, name in [(0xad, "gen_per_hasher_seed"), (0xb4, "GLOBAL_SEED_STORAGE"),
                             (0x22b, "init_slow")]:
            row, = [x.split() for x in rel if name in x]
            assert int(row[0], 16) == offset and row[1] == "R_X86_64_GOTPCREL"
            symbol = row[2].split("-")[0]
            definition, = [x for x in symbols if x.endswith(" "+symbol)]
            print(definition)
            if offset == 0xb4:
                assert int(definition.split()[1], 16) == 56
                global_name = symbol
                continue
            assert wrapper[offset-2:offset] == b"\xff\x15"
            section = (".text." if offset == 0xad else ".text.unlikely.") + symbol
            file = folder/"body"
            r.run("objcopy", "--dump-section", f"{section}={file}", obj)
            raw = file.read_bytes()
            assert len(raw) == int(definition.split()[1], 16)
            print(raw.hex(), r.digest(raw))
            print(r.run("objdump", "-dr", "-Mintel", "-j", section, obj).split("Disassembly")[1])
            rows = [x.split() for x in r.run("objdump", "-r", "-j", section, obj).splitlines()
                    if "R_X86" in x]
            if offset == 0xad:
                assert [(int(i,16), t) for i,t,_ in rows] == [
                    (4, "R_X86_64_TLSLD"), (9, "R_X86_64_PLT32"),
                    (29, "R_X86_64_DTPOFF32"), (45, "R_X86_64_DTPOFF32")]
                assert rows[0][2].split("-")[0] == rows[2][2] == rows[3][2]
                assert "PER_HASHER_NONDETERMINISM" in rows[2][2]
                assert "__tls_get_addr" in rows[1][2]
                assert raw[13:29] == code(0x5be3815, 16)
                assert raw[39:45] == code(0x5be382c, 6)
                assert raw[49:62] == code(0x5be3836, 13)
                assert code(0x5be3825, 4) == code(0x5be3832, 4) == struct.pack("<i", -1400)
                continue
            assert [(int(i,16), t) for i,t,_ in rows] == [
                (10, "R_X86_64_PLT32"), (17, "R_X86_64_GOTPCREL")]
            assert "generate_global_seed" in rows[0][2] and rows[1][2].split("-")[0] == global_name
            assert all(int(x[2].split("-")[1], 16) == 4 for x in rows)
            assert place(raw, 0x1770ba1, storage) != expected
            assert place(raw, 0x1770ba0, storage+8) != expected
            r.controls(place(raw, 0x1770ba0, storage), expected)
            print("raw", sum(a == b for a,b in zip(raw, expected, strict=True)),
                  "placed 82/82, wrong generator and storage rejected")
