"""Resolve the transient reserve callback from its callers in both images."""
from pathlib import Path
import importlib.util
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

base = 0x5be1b20
writer = 0x5be2e00
storage = 0x64dfa78
expected = r.target(base, base+124, [(0x5be177d, 0x5be0cb0), (0x5be195a, writer)])
image = r.B.read_bytes()
print("target body", r.digest(expected))
frames = r.run("readelf", "-wf", r.B)
for a, b in [(0x5be16e0, 0x5be1b1b), (0x5be0cb0, 0x5be0fd7), (writer, writer+171)]:
    line, = [x for x in frames.splitlines() if f"pc={a:016x}..{b:016x}" in x]
    print(line)
for a, b in [(0x5be16e0, 0x5be1782), (0x5be0cb0, 0x5be0dbd), (0x5be193f, 0x5be1964)]:
    print(r.run("objdump", "-Mintel", "-d", f"--start-address={a}", f"--stop-address={b}", r.B))


def check(va, pattern):
    data = bytes.fromhex(pattern)
    assert image[va-4096:va-4096+len(data)] == data


def relative(end):
    return end + struct.unpack_from("<i", image, end-4096-4)[0]


check(0x5be172d, "48d1e84839c6762b")
check(0x5be176a, "488d15")
assert relative(0x5be1771) == base
check(0x5be0cbe, "4889542408")
check(0x5be0db0, "4c89ff4889de4c89e2ff542408")
assert relative(0x5be1946) == storage
rows = r.run("readelf", "-rW", r.B).splitlines()
for slot, dest in [(storage, 0x64ffe90), (0x64e6d78, 0x5be16e0)]:
    line, = [x for x in rows if x.startswith(f"{slot:016x} ")]
    assert line.split()[2:] == ["R_X86_64_RELATIVE", f"{dest:x}"]
    print(line)


def place(raw, seed, call):
    out = bytearray(raw)
    for field, dest in [(0x29, seed), (0x40, call)]:
        assert raw[field:field+4] == bytes(4)
        struct.pack_into("<i", out, field, dest-base-field-4)
    return out


source = r.S
for iteration in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        r.S = folder/"physical"
        r.S.mkdir()
        for name in ("Cargo.lock", "lib.rs", "remove.rs"):
            shutil.copyfile(source/name, r.S/name)
        (r.S/"vendor").symlink_to((source/"vendor").resolve())
        manifest = (source/"Cargo.toml").read_text(encoding="utf-8")
        assert manifest.count('"inline-more", ') == 1
        (r.S/"Cargo.toml").write_text(manifest.replace('"inline-more", ', ''), encoding="utf-8")
        entry, edges, obj = r.build(folder, "address_entry")
        reserve, = [x.split()[2].split("-")[0] for x in edges if "reserve_rehash" in x]
        symbols = r.run("objdump", "-t", obj).splitlines()

        def body(symbol):
            row, = [x for x in symbols if x.endswith(" "+symbol) and " F " in x]
            print(row)
            section, size = row.split()[3:5]
            path = folder/"code"
            r.run("objcopy", "--dump-section", f"{section}={path}", obj)
            raw = path.read_bytes()
            assert len(raw) == int(size, 16)
            print("size", len(raw), r.digest(raw))
            rel = {}
            for line in r.run("objdump", "-r", "-j", section, obj).splitlines():
                if "R_X86" in line:
                    print(line)
                    field, kind, expression = line.split()
                    name, bias = expression.split("-")
                    assert int(bias, 16) == 4
                    rel[int(field, 16)] = (kind, name)
            return raw, rel

        parent, fields = body(reserve)
        kind, callback = fields[0x92]
        assert kind == "R_X86_64_PC32" and "reserve_rehash28" in callback
        assert parent[0x8f:0x92] == bytes.fromhex("488d15")
        assert "rehash_in_place" in fields[0xa3][1]
        raw, rel = body(callback.removeprefix(".text."))
        assert set(rel) == {0x29, 0x40}
        assert rel[0x29] == fields[0x23d] and rel[0x29][0] == "R_X86_64_GOTPCREL"
        assert "GLOBAL_SEED_STORAGE" in rel[0x29][1]
        assert rel[0x40] == fields[0x256] and rel[0x40][0] == "R_X86_64_PLT32"
        assert "rehash_address" in rel[0x40][1]
        child, _ = body(rel[0x40][1].removeprefix(".text."))
        print("writer unmatched", len(child), "vs 171", child.hex())
        print("callback raw", raw.hex())
        assert place(raw, storage+8, writer) != expected
        assert place(raw, storage, 0x5be2d40) != expected
        r.controls(place(raw, storage, writer), expected)
        print("raw", sum(a == b for a,b in zip(raw, expected, strict=True)),
              "placed 124/124, wrong slot and slot-key callback target rejected")
        if not iteration:
            print(r.run("cargo", "test", "--offline", "--release", "--locked",
                        "--manifest-path", r.S/"Cargo.toml", "--target-dir", folder))
