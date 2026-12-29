"""Resolve the transient reserve callback from its callers in both images."""
from pathlib import Path
import importlib.util
import shutil
import json
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

base = 0x5be1ba0
writer = 0x5be2d40
storage = 0x64dfa78
expected = r.target(base, base+124, [(0x5be1338, 0x5be0cb0), (0x5be151a, writer)])
image = r.B.read_bytes()
print("target body", r.digest(expected))
frames = r.run("readelf", "-wf", r.B)
for a, b in [(0x5be12a0, 0x5be16db), (0x5be0cb0, 0x5be0fd7), (writer, writer+188)]:
    line, = [x for x in frames.splitlines() if f"pc={a:016x}..{b:016x}" in x]
    print(line)
for a, b in [(0x5be12a0, 0x5be133d), (0x5be0cb0, 0x5be0dbd), (0x5be14ff, 0x5be151f)]:
    print(r.run("objdump", "-Mintel", "-d", f"--start-address={a}", f"--stop-address={b}", r.B))


def check(va, pattern):
    data = bytes.fromhex(pattern)
    assert image[va-4096:va-4096+len(data)] == data


def relative(end):
    return end + struct.unpack_from("<i", image, end-4096-4)[0]


check(0x5be12ed, "48d1e84839c6762b")
check(0x5be132a, "488d15")
assert relative(0x5be1331) == base
check(0x5be0cbe, "4889542408")
check(0x5be0db0, "4c89ff4889de4c89e2ff542408")
assert relative(0x5be1506) == storage
check(0x5be2010, "48837e10000f84c8010000")
check(0x5be2200, "ff15")
assert relative(0x5be2206) == 0x64ec280
for start, end in [(0x5be2010,0x5be201b),(0x5be21e3,0x5be2214)]:
    print(r.run("objdump","-Mintel","-d",f"--start-address={start}",f"--stop-address={end}",r.B))
rows = r.run("readelf", "-rW", r.B).splitlines()
for slot, dest in [(storage, 0x64ffe90), (0x64ec280, 0x5be12a0)]:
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
        manifest = (r.S/"Cargo.toml").read_text(encoding="utf-8").replace('[lib]', '[[bin]]\nname="testproj"')
        (r.S/"Cargo.toml").write_text(manifest, encoding="utf-8")
        with (r.S/"lib.rs").open("a") as f:
            f.write((here/"entry.rs").read_text(encoding="utf-8"))
        src = r.S/"remove.rs"
        assert src.read_text(encoding="utf-8").count("inline(always)") == 1
        src.write_text(src.read_text(encoding="utf-8").replace("inline(always)", "inline(never)"), encoding="utf-8")
        r.run("cargo","rustc","--offline","--locked","--release","--manifest-path",
              r.S/"Cargo.toml","--target-dir",folder,"--","--emit=obj","-Ccodegen-units=1")
        obj, = (folder/"release/deps").glob("testproj-*.o")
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
                    assert int(bias, 16) == (5 if name.startswith(".LCPI") else 4)
                    rel[int(field, 16)] = (kind, name)
            return raw, rel

        restore, = [x.split()[-1] for x in symbols if " F " in x and "restore_slot" in x]
        entry, edges = body(restore)
        reserve, = [name for kind,name in edges.values() if "reserve_rehash" in name]
        parent, fields = body(reserve.removeprefix(".text.unlikely."))
        kind, callback = fields[0x93]
        assert kind == "R_X86_64_PC32" and "reserve_rehash28" in callback
        assert parent[0x90:0x93] == bytes.fromhex("488d15")
        assert "rehash_in_place" in fields[0x9f][1]
        raw, rel = body(callback.removeprefix(".text."))
        assert set(rel) == {0x29, 0x40}
        assert rel[0x29] == fields[0x229] and rel[0x29][0] == "R_X86_64_GOTPCREL"
        assert "GLOBAL_SEED_STORAGE" in rel[0x29][1]
        assert rel[0x40] == fields[0x242] and rel[0x40][0] == "R_X86_64_PLT32"
        assert "Lanes" in rel[0x40][1]
        child, _ = body(rel[0x40][1].removeprefix(".text."))
        print("writer unmatched", len(child), "vs 188", child.hex())
        print("callback raw", raw.hex())
        assert place(raw, storage+8, writer) != expected
        assert place(raw, storage, 0x5be2e00) != expected
        r.controls(place(raw, storage, writer), expected)
        print("raw", sum(a == b for a,b in zip(raw, expected, strict=True)),
              "placed 124/124, wrong slot and address callback target rejected")
        result = dict(target_sha256=r.pin, component="evm", dependency="hashbrown",
                      label="transient slot reserve callback", va=hex(base), size=len(raw),
                      target_body_sha256=r.digest(expected), source_sha256=r.digest(raw),
                      compiler_hex=raw.hex(), raw_equal=sum(a==b for a,b in zip(raw,expected,strict=True)),
                      placed_equal=124, fields=[dict(offset=k,kind=kind,label=name,bias=4,
                          destination=hex(storage if k==41 else writer)) for k,(kind,name) in rel.items()])
        if not iteration:
            first = result
        assert result == first
print(json.dumps(result,sort_keys=True))
