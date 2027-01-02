"""#115 transient unwind. Static target inspection and independent Rust only."""
import importlib.util
import json
from pathlib import Path
import runpy
import sys
import tempfile

sys.dont_write_bytecode = True
here = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("removal", here.parent/"inner-remove-i3918/replay.py")
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)
base = 0x5be1020
inner = 0x5be0cb0
expected = r.target(base, base+182, [(0x5be1338, inner), (0x5be177d, inner), (0x5be0fc4, base)])
image = r.B.read_bytes()
print(r.run("rustc", "-vV"))
tools = runpy.run_path("tools/foundation_lsda_call_site.py")
sections = {s["name"]: s for s in tools["parse_sections"](image)}


def blob(section):
    return image[section["offset"]:section["offset"]+section["size"]]


eh, gcc = [sections[name] for name in (".eh_frame", ".gcc_except_table")]
_, frames = tools["walk_eh_frame"](blob(eh), eh["va"])
for va, end in [(inner, 0x5be0fd7), (0x5be0fe0, 0x5be1017), (0x5be12a0, 0x5be16db),
                (0x5be16e0, 0x5be1b1b), (base, base+182)]:
    frame, = [f for f in frames if f["entry"] == va and f["end"] == end]
    print(hex(va), hex(end), frame["record_bytes_hex"])
    if va == inner:
        assert not frame["lsda"]["indirect"]
        lsda = frame["lsda"]["value"]
assert lsda == 0x3fcfc8
raw = blob(gcc)[lsda-gcc["va"]:][:32]


def valid(data):
    table = tools["decode_lsda"](data, lsda, lsda)
    assert table["header"]["lpstart_encoding"] == 255
    site, = [row for row in table["call_sites"] if row["start_offset"] <= 0x109 <
             row["start_offset"] + row["byte_length"]]
    return (site["start_offset"], site["byte_length"], int(site["landing_pad"], 16),
            site["action"]) == (256, 13, 0x30c, 0)


assert valid(raw)
print(hex(lsda), raw.hex(), tools["decode_lsda"](raw, lsda, lsda))
bad = raw.replace(bytes.fromhex("8c06"), bytes.fromhex("8d06"))
assert not valid(bad)
print("rejected landing +1")
for a, b in [(0x5be132a,0x5be133d), (0x5be176a,0x5be1782), (inner,0x5be0cdf),
             (0x5be0d85,0x5be0dbd), (0x5be0fbc,0x5be0fd7), (0x5be0fe0,0x5be1017)]:
    print(r.run("objdump", "-d", "-Mintel", "--insn-width=16",
                f"--start-address={a}", f"--stop-address={b}", r.B))


def check(va, pattern):
    data = bytes.fromhex(pattern)
    assert image[va-4096:va-4096+len(data)] == data


check(0x5be1336, "31c9")
check(0x5be1771, "488d0d68f8ffff")
check(0x5be0cbe, "4889542408")
check(0x5be0cd9, "4989cc")
check(0x5be0d85, "4c8964241848c74424204000000048895c2410")
check(0x5be0db9, "ff542408")
check(0x5be0fbc, "4889c3488d7c2410")
check(0x5be1010, "ff258ae48f00")
row, = [x for x in r.run("readelf", "-rW", r.B).splitlines() if x.startswith("00000000064df4a0 ")]
assert row.split()[2:] == ["R_X86_64_RELATIVE", "635de30"]
print(row)


def build(folder, thin):
    args = ["rustc", "--edition=2024", "-O", "-Ccodegen-units=1", "-Clink-dead-code=yes",
            "-Crelocation-model=pie", "--out-dir", folder, here/"probe.rs"]
    r.run(*args, *(["-Clto=thin", "-Csave-temps"] if thin else ["--emit=obj"]))
    obj, = sorted(folder.glob("probe.probe.*.rcgu.o" if thin else "probe.o"))
    symbol, = [x.split()[-1] for x in r.run("nm", "-S", obj).splitlines()
               if "ScopeGuard" in x and "rehash_in_place" in x]
    section = ".text." + symbol
    assert "R_X86" not in r.run("objdump", "-r", "-j", section, obj)
    edge, = [x for x in r.run("objdump", "-r", obj).splitlines()
             if section in x and "R_X86_64_PLT32" in x]
    print(edge)
    path = folder/"body"
    r.run("objcopy", "--dump-section", f"{section}={path}", obj)
    data = path.read_bytes()
    equal = sum(a == b for a, b in zip(data, expected, strict=True))
    print("thin", thin, "raw equal", equal, r.digest(data), data.hex())
    return dict(target_sha256=r.pin, component="evm", dependency="rust-std",
                label="hashbrown rehash scope guard", va=hex(base), size=len(data),
                symbol=symbol, compiler_hex=data.hex(), source_sha256=r.digest(data),
                target_body_sha256=r.digest(expected), raw_equal=equal, relocations=[])


with tempfile.TemporaryDirectory(dir="work") as tmp:
    folder = Path(tmp)
    assert build(folder, False)["raw_equal"] < 182
    lib = folder/"libmodel.rlib"
    r.run("rustc", "--edition=2024", "-O", "--crate-type=rlib", "--crate-name=model",
          r.S.parent/"lib.rs", "-o", lib)
    r.run("rustc", "--edition=2024", "-O", "--extern", f"model={lib}",
          here/"differential.rs", "-o", folder/"diff")
    print(r.run(folder/"diff"))
for i in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        result = build(Path(tmp), True)
        r.controls(bytes.fromhex(result["compiler_hex"]), expected)
        if i == 0:
            first = result
        assert first == result
print(json.dumps(result, sort_keys=True))
