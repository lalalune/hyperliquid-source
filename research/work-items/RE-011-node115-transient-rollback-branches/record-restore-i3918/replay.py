"""Check the tag-10 call edges and initial table data. Execute only local Rust."""
from pathlib import Path
import importlib.util
import sys
import struct
import tempfile

helper = Path(__file__).resolve().parents[1] / "inner-remove-i3918/replay.py"
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("removal", helper)
r = importlib.util.module_from_spec(spec)
spec.loader.exec_module(r)

here = Path(__file__).parent
image = r.B.read_bytes()
assert r.digest(image) == r.pin
print("node115", r.pin, r.run("rustc", "-V"), r.run("objdump", "--version").splitlines()[0])
print(r.run("python3", here.parent/"verify.py"))
frame, = [x for x in r.run("readelf", "-wf", r.B).splitlines()
          if "pc=0000000005be3400..0000000005be3b49" in x]
print(frame)
for a, b in [(0x5be372b, 0x5be3915), (0x5be39f6, 0x5be3a33), (0x5be3ae9, 0x5be3b3a)]:
    print(r.run("objdump", "-d", "--insn-width=16", "-Mintel", f"--start-address={a}", f"--stop-address={b}", r.B))

# Initial inner RawTable. The seed at bucket end -8 is separate.
template = 0x64bf8c8
controls = 0x450150
for va, target in [(0x5be3857, template+16), (0x5be3863, template)]:
    data = image[va-4096:va-4096+7]
    assert data[:3] == bytes.fromhex("0f1005")
    assert va + 7 + struct.unpack_from("<i", data, 3)[0] == target
assert image[0x5be385e-4096:0x5be3863-4096] == bytes.fromhex("0f11442414")
assert image[0x5be386a-4096:0x5be386f-4096] == bytes.fromhex("0f11442404")
headers = r.run("readelf", "-lW", r.B)
for line in headers.splitlines():
    if line.strip().startswith("LOAD"):
        print(line)
        _, off, va, _, size, *_ = line.split()
        va, off, size = [int(x, 16) for x in (va, off, size)]
        for addr, delta in [(template, 8192), (controls, 0), (0x5be3857, 4096)]:
            if va <= addr < va+size:
                assert va-off == delta
rows = [x for x in r.run("readelf", "-rW", r.B).splitlines()
        if x.startswith("00000000") and template <= int(x.split()[0], 16) < template+32]
row, = rows
assert int(row.split()[0], 16) == template and row.split()[2:] == ["R_X86_64_RELATIVE", "450150"]
print(row)
header = image[template-8192:template-8192+32]
empty = image[controls:controls+16]
print("template", header.hex(), "control group", empty.hex())
assert header == bytes(32) and empty == b"\xff"*16


def matches(pointer, words, group, local):
    return pointer == controls and words == bytes(24) and group == local


for build in range(2):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        folder = Path(tmp)
        code, rel, obj = r.build(folder, "rollback_transient_record")
        fields = [x.split() for x in rel if "R_X86" in x]
        for offset, name, site, dest in [(0x83, "address_entry", 0x5be37c8, 0x5be1e70),
                                         (0x196, "erase_transient_slot", 0x5be3a0c, 0x5be3340),
                                         (0x1e6, "restore_slot", 0x5be3a2c, 0x5be1fd0)]:
            field, = [x for x in fields if int(x[0], 16) == offset]
            symbol, bias = field[2].split("-")
            assert name in symbol and int(bias, 16) == 4
            direct = field[1] == "R_X86_64_PLT32"
            assert direct or field[1] == "R_X86_64_GOTPCREL"
            assert code[offset-1] == 232 if direct else code[offset-2:offset] == b"\xff\x15"
            call = image[site-4096:site-4096+5]
            assert call[0] == 232 and site+5+struct.unpack_from("<i", call, 1)[0] == dest
            print("edge", name, hex(offset), hex(site), call.hex(), hex(dest))
        field, = [x for x in fields if int(x[0], 16) == 0x16a]
        assert field[1] == "R_X86_64_PC32"
        symbol, bias = field[2].split("-")
        assert int(bias, 16) == 4
        line, = [x for x in r.run("objdump", "-t", obj).splitlines() if x.endswith(" "+symbol)]
        print(line)
        start, _, _, section, length, _ = line.split()
        assert section == ".rodata.cst16" and int(length, 16) == 16
        path = folder/"constants"
        r.run("objcopy", "--dump-section", f"{section}={path}", obj)
        start = int(start, 16)
        local = path.read_bytes()[start:start+16]
        print("local control group", local.hex())
        # LEA of the constant then pointer, 8 zero bytes and 16 zero bytes.
        assert code[0x167:0x16a] == bytes.fromhex("488d15")
        assert code[0x16e:0x183] == bytes.fromhex("488956d848c746e000000000660fefc0f30f7f46e8")
        assert matches(controls, header[8:], empty, local)
        assert not matches(controls+16, header[8:], empty, local)
        r.controls(local, empty)
        r.controls(header[8:], bytes(24))
        print("rejected shifted pointer, control and counter corruptions")
        if build == 0:
            deps = folder/"release/deps"
            lib, = sorted(deps.glob("libnode115_transient_rollback_physical*.rlib"))
            model = folder/"libmodel.rlib"
            r.run("rustc", "--edition=2024", "--crate-name=model", "--crate-type=rlib",
                  "-O", r.S.parent/"lib.rs", "-o", model)
            driver = folder/"driver"
            r.run("rustc", "--edition=2024", "-O", here/"differential.rs", "-L", f"dependency={deps}",
                  "--extern", f"physical={lib}", "--extern", f"model={model}", "-o", driver)
            print(r.run(driver).strip())
