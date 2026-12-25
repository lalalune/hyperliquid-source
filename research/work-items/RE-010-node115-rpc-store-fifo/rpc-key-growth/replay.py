"""Static #115 FIFO growth comparison. Run from repo root."""
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

packet = Path(__file__).parent
target = Path("artifacts/node/115/hl-node")
source = Path("src/node115-rpc-store-fifo/lib.rs")
pin = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
if not __debug__:
    raise RuntimeError("assertions required")
data = target.read_bytes()
assert hashlib.sha256(data).hexdigest() == pin
print("RE-011 #3922", pin, "pyelftools", elftools.__version__)
subprocess.run(["python3", "-B", packet.parent/"verify.py", "--target", target], check=True)
support = runpy.run_path("research/work-items/RE-001-node115-registry-row-labels/verify.py")
image = support["Image"](data)
slots = image.relocs()
_, fdes = support["eh_frame_records"](data, image.sections)
dyn = ELFFile(io.BytesIO(data)).get_section_by_name(".dynsym")
for slot, idx, name in [(0x64df568, 8, "memmove"), (0x64df508, 7, "memcpy")]:
    assert slots[slot][:2] == (idx << 32 | 6, 0)
    sym = dyn.get_symbol(idx)
    assert sym.name == name and sym["st_shndx"] == "SHN_UNDEF"
    print(hex(slot), idx, name)


def body(va, size):
    f, = [f for f in fdes if f["start"] == va]
    assert f["end"] == va + size
    raw = image.get(va, size)
    print("FDE", hex(va), hex(va + size), raw.hex())
    return raw


def relocated(obj, sec):
    rel = obj.get_section_by_name(".rela" + sec.name)
    table = obj.get_section(rel["sh_link"])
    return [(r["r_offset"], r["r_info_type"], table.get_symbol(r["r_info_sym"]).name,
             r["r_addend"]) for r in rel.iter_relocations()]


def place(raw, va, slot):
    out = bytearray(raw)
    for offset, address in [(13, slot), (109, 0x64df568), (148, 0x64df508)]:
        struct.pack_into("<i", out, offset, address - va - offset - 4)
    return bytes(out)


def compare(obj, call, indirect, va, helper):
    callbytes = image.get(call, 6)
    assert callbytes == b"\xff\x15" + struct.pack("<i", indirect-call-6)
    assert slots[indirect][:2] == (8, va)
    assert slots[helper][:2] == (8, 0x5962b60)
    print("call", hex(call), callbytes.hex(), hex(indirect), hex(va), hex(helper), "-> 0x5962b60")
    expected = body(va, 152)
    funcs = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC"]
    grow, = [s for s in funcs if "vec_deque" in s.name and "4grow17" in s.name]
    one, = [s for s in funcs if "8grow_one17" in s.name]
    update, = [s for s in funcs if "6update17" in s.name]
    caller = obj.get_section(update["st_shndx"])
    edge, = [r for r in relocated(obj, caller) if r[2] == grow.name]
    off = edge[0]
    assert edge[1:] == (9, grow.name, -4)
    assert caller.data()[off-2:off+4] == bytes.fromhex("ff1500000000")
    print(update.name, update["st_size"], edge, "grow_one object size", one["st_size"])
    sec = obj.get_section(grow["st_shndx"])
    raw = sec.data()
    assert grow["st_value"] == 0 and grow["st_size"] == len(raw) == len(expected)
    rels = relocated(obj, sec)
    assert rels == [(13, 9, one.name, -4), (109, 9, "memmove", -4), (148, 9, "memcpy", -4)]
    linked = place(raw, va, helper)
    print("object", raw.hex(), rels)
    print("placed", linked.hex(), "raw equal", sum(a == b for a, b in zip(raw, expected)))
    assert linked == expected
    wrong = 0x64e5108 if helper == 0x64e4fe8 else 0x64e4fe8
    assert place(raw, va, wrong) != expected
    assert raw.count(bytes.fromhex("0f96c1")) == 1
    assert place(raw.replace(bytes.fromhex("0f96c1"), bytes.fromhex("0f92c1")), va, helper) != expected
    print("152/152 placed. Rejected swapped alias and strict split test.")


one = body(0x5962b60, 100)
assert one[38:50] == bytes.fromhex("41b80100000041b920000000")
assert one[53:58] == b"\xe8" + struct.pack("<i", 0x5963650-0x5962b9a)
subprocess.run(["rustc", "-Vv"], check=True)
with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libfifo.rlib"
    cmd = ["rustc", "--edition=2024", "-O"]
    subprocess.run(cmd + ["--crate-name", "fifo", "--crate-type=rlib", source, "-o", lib], check=True)
    build = cmd + [packet/"store.rs", "--extern", f"fifo={lib}"]
    for flags, args in [
        ([], (0x57e6bd3, 0x64e5f48, 0x57fed30, 0x64e4fe8)),
        (["--cfg", "block"], (0x57e6f5d, 0x64ebce0, 0x5800210, 0x64e5108)),
    ]:
        objects = []
        path = Path(tmp)/"store.o"
        for _ in range(2):
            subprocess.run(build + flags + ["--crate-type=lib", "--emit=obj", "-o", path], check=True)
            objects.append(path.read_bytes())
        assert objects[0] == objects[1]
        print("identical builds", flags, hashlib.sha256(objects[0]).hexdigest())
        compare(ELFFile(io.BytesIO(objects[0])), *args)
    tests = Path(tmp)/"tests"
    subprocess.run(build + ["--test", "-o", tests], check=True)
    subprocess.run([tests, "--test-threads=1"], check=True)
print("Both RPC queue growth checks passed.")
