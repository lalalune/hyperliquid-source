"""Offline comparison of the second reset symbol. Run from the repository root."""
import hashlib
import io
from pathlib import Path
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PC, FDE, CIE, LSDA = 0x2db0a10, 0x11a3b8c, 0x103d604, 0x281488


def check(ok, why):
    if not ok:
        raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def word(data, at):
    return struct.unpack_from("<i", data, at)[0]


def put(data, at, value):
    struct.pack_into("<i", data, at, value)


def target():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        check(hashlib.file_digest(stream, "sha256").hexdigest() == NODE, "node")
        elf = ELFFile(stream)

        def read(name, address, size):
            s = elf.get_section_by_name(name)
            off = address - s["sh_addr"]
            check(0 <= off <= s["sh_size"] - size, name)
            stream.seek(s["sh_offset"] + off)
            return stream.read(size)

        h = 0xb9ea40
        entry = read(".eh_frame_hdr", 0xbee02c, 8)
        check((h + word(entry, 0), h + word(entry, 4)) == (PC, FDE), "index")
        f = read(".eh_frame", FDE, 36)
        check((word(f, 0), FDE + 4 - word(f, 4), FDE + 8 + word(f, 8),
               word(f, 12), f[16], FDE + 17 + word(f, 17))
              == (32, CIE, PC, 98, 4, LSDA), "FDE fields")
        table = read(".gcc_except_table", LSDA, 12)
        check(table[:4] == bytes([255, 255, 1, 8]) and max(table[4:]) < 128,
              "cleanup-only four single-byte ULEBs per row")
        check(tuple(table[4:]) == (19, 5, 68, 0, 24, 74, 0, 0), "call sites")
        return (read(".text", PC, 98), read(".eh_frame", CIE, 32), f, table)


def build(extra):
    src = (HERE / "probe.rs").read_bytes()
    check(sha(src) == "5da65882f771d3e3b801b87869b27cf7410bcfb50129099a8d0c3e3eabfc0d7c",
          "reviewed probe")
    cmd = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu",
           "--edition=2021", "--crate-type", "lib", "--emit=obj", "-Copt-level=3",
           "-Coverflow-checks=true", "-Ccodegen-units=4",
           "-Cllvm-args=-inline-threshold=225", *extra, "probe.rs"]
    print(" ".join(cmd), flush=True)
    with tempfile.TemporaryDirectory() as d:
        Path(d, "probe.rs").write_bytes(src)
        subprocess.run(cmd, cwd=d, check=True)
        objects = [p.read_bytes() for p in Path(d).glob("*.o")]
        selected = [b for b in objects if ELFFile(io.BytesIO(b)).get_section_by_name(".text.second")]
        check(len(selected) == 1, "unique reset object")
        print("object sha256", sha(selected[0]), flush=True)
        return selected[0]


def extract(blob):
    obj = ELFFile(io.BytesIO(blob))

    def relocs(name):
        sec = obj.get_section_by_name(".rela" + name)
        symbols = obj.get_section(sec["sh_link"])
        for r in sec.iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            label = sym.name or obj.get_section(sym["st_shndx"]).name
            yield r["r_offset"], r["r_info_type"], r["r_addend"], label

    text = obj.get_section_by_name(".text.second").data()
    table = obj.get_section_by_name(".gcc_except_table.second").data()
    check(obj.get_section_by_name(".rela.gcc_except_table.second") is None, "LSDA relocation")
    eh = obj.get_section_by_name(".eh_frame").data()
    refs = list(relocs(".eh_frame"))
    start, = [o - 8 for o, k, a, s in refs if (k, a, s) == (2, 0, ".text.second")]
    base = start + 4 - word(eh, start + 4)
    cie = eh[base:base + 4 + word(eh, base)]
    fde = eh[start:start + 4 + word(eh, start)]
    check((start + 17, 2, 0, ".gcc_except_table.second") in refs and
          (base + 19, 2, 0, "DW.ref.rust_eh_personality") in refs, "PC32 bindings")
    check(word(fde, 12) == len(text), "source extent")
    print("object CIE/FDE offsets", hex(base), hex(start), flush=True)
    return (text, cie, fde, table), list(relocs(".text.second"))


def compare(parts, expected):
    text, cie, fde, table = map(bytearray, parts)
    if not (len(fde) == 40 and word(fde, 0) == 36 and word(fde, 4) == 36
            and fde[36:] == bytes(4) and len(text) == 98):
        return False
    if any(word(buf, off) for buf, off in
           [(text, 20), (text, 40), (text, 94), (cie, 19), (fde, 8), (fde, 17)]):
        return False
    for off, dest in [(20, 0x2474870), (40, 0x64df4a0), (94, 0x63f0a50)]:
        put(text, off, dest - (PC + off + 4))
    put(cie, 19, 0x64efa28 - (CIE + 19))
    del fde[36:]
    put(fde, 0, len(fde) - 4)
    put(fde, 4, FDE + 4 - CIE)
    put(fde, 8, PC - (FDE + 8))
    put(fde, 17, LSDA - (FDE + 17))
    return (text, cie, fde, table) == expected


def dump(label, parts):
    for name, buf in zip(("text", "cie", "fde", "lsda"), parts):
        print(label, name, len(buf), buf.hex(), flush=True)


def main():
    print(HERE.name, NODE, "python3 -I research/work-items/" + HERE.name + "/replay.py", flush=True)
    expected = target()
    dump("target", expected)
    bad, _ = extract(build(["-Clto=thin"]))
    dump("explicit-thin", bad)
    check(bad[3] != expected[3] and not compare(bad, expected), "negative build")
    blob = build([])
    check(blob == build([]), "repeat build")
    parts, calls = extract(blob)
    dump("default", parts)
    print("text relocations", calls, flush=True)
    check([(o, k, a) for o, k, a, _ in calls] == [(20, 4, -4), (40, 9, -4), (94, 4, -4)]
          and "BTreeMap" in calls[0][3] and "4drop" in calls[0][3]
          and [r[3] for r in calls[1:]] == ["_rjem_sdallocx", "_Unwind_Resume"], "calls")
    check(sha(parts[0]) == "be9c6191d6f71e68ad6bf7858f60cc17ab1713b72642264edfdf49a78a2ca696",
          "original unplaced text")
    check(compare(parts, expected), "placement comparison")
    print("raw equal bytes", [sum(a == b for a, b in zip(x, y)) if len(x) == len(y)
                              else "extent mismatch" for x, y in zip(parts, expected)], flush=True)
    for j, part in enumerate(parts):
        for i in range(len(part)):
            changed = list(parts)
            changed[j] = bytearray(part)
            changed[j][i] ^= 1
            check(not compare(changed, expected), (j, i))
    print("PASS placed text 98/98 CIE 32/32 repacked FDE 36/36 raw LSDA 12/12", flush=True)
    print("single-byte mutations rejected", sum(map(len, parts)), flush=True)


if __name__ == "__main__":
    main()
