"""Extend the adjacent authenticated store replay with a mixed-row build."""
import hashlib
import io
from pathlib import Path
import runpy
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

packet = Path(__file__).parent
base = runpy.run_path(str(packet.parent/"rpc-key-growth/replay.py"))
body, slots = base["body"], base["slots"]
finish = body(0x5963650, 233)
for call, slot, dest in [
    (0x59636bd, 0x64df580, 0x635a790),
    (0x59636cb, 0x64df588, 0x635a7a0),
    (0x59636f6, 0x64df590, 0x63577f0),
    (0x5963701, 0x64df480, 0x6355830),
]:
    i = call - 0x5963650
    assert finish[i:i+6] == b"\xff\x15" + struct.pack("<i", slot-call-6)
    assert slots[slot][:2] == (8, dest)
    print("finish", hex(call), hex(slot), hex(dest))
assert slots[0x64df498][:2] == (8, 0x141e264)
print("error", hex(0x64df498), hex(0x141e264))


def compare(binary):
    obj = ELFFile(io.BytesIO(binary))
    funcs = {s.name: s for s in obj.get_section_by_name(".symtab").iter_symbols()
             if s["st_info"]["type"] == "STT_FUNC"}

    def section(name):
        sym = funcs[name]
        sec = obj.get_section(sym["st_shndx"])
        assert sym["st_value"] == 0 and sym["st_size"] == len(sec.data())
        return sec

    def edges(name):
        return base["relocated"](obj, section(name))

    shared = set()
    for caller, va, slot in [("11transaction17", 0x57fed30, 0x64e4fe8),
                             ("5block17", 0x5800210, 0x64e5108)]:
        name, = [n for n in funcs if caller in n]
        edge, = [r for r in edges(name) if "4grow17" in r[2]]
        offset, kind, grow, addend = edge
        assert (kind, addend) == (9, -4)
        assert section(name).data()[offset-2:offset+4] == bytes.fromhex("ff1500000000")
        one = edges(grow)[0][2]
        assert "8grow_one17" in one
        assert edges(grow) == [(13, 9, one, -4), (109, 9, "memmove", -4), (148, 9, "memcpy", -4)]
        raw = section(grow).data()
        print("mixed", name, edge, edges(grow), raw.hex())
        assert base["place"](raw, va, slot) == body(va, 152)
        shared.add(one)
    one, = shared
    helper, = [n for n in funcs if "11finish_grow17" in n]
    print("finish object size", len(section(helper).data()), "target", len(finish))
    raw = section(one).data()
    rel = edges(one)
    print(one, raw.hex(), rel)
    assert len(raw) == len(base["one"]) == 100
    records = obj.get_section_by_name(".rela" + section(one).name)
    target = obj.get_section(records["sh_link"]).get_symbol(records.get_relocation(0)["r_info_sym"])
    assert target["st_info"]["type"] == "STT_SECTION" and target["st_value"] == 0
    assert target["st_shndx"] == funcs[helper]["st_shndx"]
    print("direct section", target["st_shndx"], section(helper).name)
    assert rel[0] == (54, 4, "", -4)
    assert rel[1:] == [(96, 9, "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error", -4)]
    assert raw[53:58] == bytes.fromhex("e800000000")
    assert raw[94:] == bytes.fromhex("ff1500000000")

    def place(buf, dest=0x5963650, error=0x64df498):
        out = bytearray(buf)
        for (off, _, _, add), address in zip(rel, (dest, error)):
            struct.pack_into("<i", out, off, address + add - (0x5962b60 + off))
        return bytes(out)

    print("placed", place(raw).hex(), "raw equal", sum(x == y for x, y in zip(raw, base["one"])))
    assert place(raw) == base["one"]
    assert place(raw, dest=0x5963651) != base["one"]
    assert place(raw, error=0x64df490) != base["one"]
    others = [section(n).data() for n in funcs if "8grow_one17" in n and n != one]
    assert sorted(struct.unpack_from("<I", r, 46)[0] for r in others) == [40, 408]
    for other in others:
        assert len(other) == 100 and place(other) != base["one"]
        print("rejected row", other.hex())
    print("100/100 placed. Rejected shifted finish, wrong error slot and both row specializations.")


with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp)/"libfifo.rlib"
    cmd = ["rustc", "--edition=2024", "-O"]
    subprocess.run(cmd + ["--crate-name", "fifo", "--crate-type=rlib", base["source"], "-o", lib], check=True)
    obj = Path(tmp)/"multi.o"
    builds = []
    for _ in range(2):
        subprocess.run(cmd + ["-Cllvm-args=-inline-threshold=100", "--crate-type=lib", "--emit=obj",
                              packet/"multi.rs", "--extern", f"fifo={lib}", "-o", obj], check=True)
        builds.append(obj.read_bytes())
    assert builds[0] == builds[1]
    print("mixed builds identical", hashlib.sha256(builds[0]).hexdigest())
    compare(builds[0])
