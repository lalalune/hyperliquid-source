"""Compile the fixed tick lookup and check the shared writer in the same object."""
from pathlib import Path
import struct
import subprocess as sp
import sys
import tempfile

here = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, str(here.parent/"tick-caller"))
import compare as elf

HASH, WRITE = 0x47172c0, 0x45927a0


def source():
    text = (here.parent/"tick-caller/tick.rs").read_text()
    start = text.index("#[inline(never)]")
    end = text.index("#[inline(never)]", start+1)
    text = text[:start] + (here/"hash.rs").read_text() + text[end:]
    return (text[text.index("use std::arch"):]
            .replace("use std::arch", "use std::hash::{BuildHasher, RandomState, Hasher};\nuse std::arch")
            .replace("seeds: [u64; 2]", "seeds: RandomState")
            .replace("m.seeds[0], m.seeds[1]", "&m.seeds"))


def get(data, table, key):
    row, = [line.split() for line in table if key in line]
    assert int(row[0], 16) == 0
    name = ".text."+row[-1]
    raw = elf.section(data, name)
    assert len(raw) == int(row[1], 16)
    return name, raw


def check(obj, control=False):
    data = obj.read_bytes()
    table = sp.check_output(["nm", "-S", obj], text=True).splitlines()
    writer, w = get(data, table, "5write17h")
    assert "hash..sip" in writer
    assert not any(s["name"] == ".rela"+writer for s in elf.sections(data))
    native = elf.read(WRITE, elf.ends[WRITE]-WRITE)
    assert len(native) == len(w) == 471
    diff = [i for i,(a,b) in enumerate(zip(w,native)) if a != b]
    print(hex(WRITE), hex(elf.ends[WRITE]), writer, elf.sha(w), "diff", diff, w.hex())
    if control:
        assert diff == [35] and w[35] == 0xfb and native[35] == 0xf8
        return
    assert w == native
    name, raw = get(data, table, "6digest17h")
    target = elf.read(HASH, elf.ends[HASH]-HASH)
    assert len(target) == len(raw) == 371
    print(hex(HASH), hex(elf.ends[HASH]), name, elf.sha(raw), raw.hex())
    print("target", elf.sha(target), target.hex())
    off, info, add = struct.unpack("<QQq", elf.section(data, ".rela"+name))
    assert (off, info & 0xffffffff, add) == (124, 4, -4)
    assert raw[off-6:off+4] == bytes.fromhex("ba08000000e800000000")
    rels = sp.check_output(["objdump", "-r", "-j", name, obj], text=True)
    rec, = [line.split() for line in rels.splitlines() if "R_X86_64_" in line]
    assert rec[2] == writer+"-0x0000000000000004"
    print(*rec, "=>", hex(WRITE))
    placed = bytearray(raw)
    struct.pack_into("<i", placed, off, WRITE-HASH-off+add)
    assert placed == target
    print("raw equal", sum(a == b for a,b in zip(raw,target)), "placed", len(placed))
    for addr, length in [(0x4717440,20),(0x47175b0,16)]:
        body = elf.read(addr, elf.ends[addr]-addr)
        site, = [i for i,b in enumerate(body[:-4]) if b == 232 and
                 addr+i+5+struct.unpack_from("<i",body,i+1)[0] == WRITE]
        assert body[site-8:site] == b"\xba"+struct.pack("<I",length)+bytes.fromhex("4889c6")
        print(hex(addr+site-8), body[site-8:site+5].hex(), length, "=>", hex(WRITE))
    for body, ref in [(placed,target),(w,native)]:
        for i in range(len(body)):
            bad = bytearray(body)
            bad[i] ^= 1
            assert bad != ref
    print("842 byte mutations rejected")
    for part,(addr,dests) in elf.plans.items():
        elf.check(obj, part, addr, dests)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        src, obj = Path(tmp)/"chain.rs", Path(tmp)/"chain.o"
        args = ["rustc","--edition=2024","-O","-Coverflow-checks=yes","-Ccodegen-units=1","--emit=obj"]
        print(*args)
        for control in (True, False):
            src.write_text(source().replace("[u8; 20]", "[u8]") if control else source())
            builds = []
            for _ in range(2):
                sp.run([*args,"--remap-path-prefix="+tmp+"=chain",src,"-o",obj],check=True)
                builds.append(obj.read_bytes())
            assert builds[0] == builds[1]
            print("control", control, "source", elf.sha(src.read_bytes()), "object", elf.sha(builds[0]))
            check(obj, control)
