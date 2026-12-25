"""Offline RE-002 #3929. Compile independent objects and read the ELF as data."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from subprocess import run
from tempfile import TemporaryDirectory

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("run without -O")

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = Path("src/node115-db/vendor")
LIB = VENDOR / "siphasher-1.0.4"
PROBE = Path(__file__).with_name("probe.rs")
WRITER = 0x45927a0
RUST = ["rustc", "+1.95.0", "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3"]


def digest(data):
    return sha256(data).hexdigest()


def target_bodies():
    with open("artifacts/node/115/hl-node", "rb") as stream:
        assert digest(stream.read()) == NODE
        print("node115", NODE)
        elf = ELFFile(stream)
        assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
        text = elf.get_section_by_name(".text")
        frame = elf.get_section_by_name(".eh_frame")
        code, records = text.data(), frame.data()
    bodies = {}
    # CIE 0xca6ed8 uses signed pcrel sdata4 for the initial location.
    for fde, start, size in [
        (0xd044f8, 0x2385530, 391), (0xe6e460, 0x3ed25b0, 290),
        (0xef9bf0, 0x4716730, 188), (0xef9fc0, 0x4717440, 363),
        (0xef9fdc, 0x47175b0, 363), (0xed66f8, WRITER, 471),
    ]:
        _, cie, delta, length = unpack_from("<IIiI", records, fde - frame["sh_addr"])
        assert fde + 4 - cie == 0xca6ed8
        assert (fde + 8 + delta, length) == (start, size)
        pos = start - text["sh_addr"]
        body = code[pos:pos + size]
        assert pos >= 0 and len(body) == size
        bodies[start] = body
        print(f"fde={fde:#x} text={start:#x}+{size} sha256={digest(body)}")
    return bodies


def consumers(bodies):
    decoder = Cs(CS_ARCH_X86, CS_MODE_64)
    ins = {}
    for va, body in bodies.items():
        for i in decoder.disasm(body, va):
            ins[i.address] = i
    for site, dest in [(0x2385598, 0x4717440), (0x23855a8, 0x3ed25b0),
                       (0x4716787, 0x47175b0), (0x47167ab, 0x3ee6620),
                       (0x47174b4, WRITER), (0x4717624, WRITER)]:
        i = ins[site]
        assert i.mnemonic == "call" and i.bytes[0] == 0xe8
        assert site + 5 + unpack_from("<i", i.bytes, 1)[0] == dest
        print(f"call {site:#x} {i.bytes.hex()} -> {dest:#x}")
    for addr in (
        0x238555a, 0x238555d, 0x2385561, 0x2385565, 0x2385576, 0x238557d, 0x2385584, 0x238558b, 0x238559d,
        0x23855a2, 0x23855a5, 0x23855b3, 0x23855b7, 0x23855b9, 0x23855cb, 0x23855d6,
        0x23855f2, 0x3ed25b4, 0x3ed25bf, 0x3ed25c2, 0x3ed25e9, 0x3ed2631, 0x3ed2635, 0x3ed263d,
        0x3ed2644, 0x3ed264d, 0x3ed2654, 0x3ed2658, 0x3ed2663, 0x3ed269c, 0x4716752, 0x4716756, 0x4716770,
        0x4716774, 0x4716784, 0x47167a8, 0x47174ac, 0x471761c, 0x4717510,
    ):
        i = ins[addr]
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}")


def build(tmp):
    sources = [LIB / name for name in ("Cargo.toml", "README.md", "src/lib.rs",
                                       "src/common.rs", "src/sip.rs", "src/sip128.rs")]
    sources += [VENDOR / "phf_shared-0.13.1" / name for name in ("Cargo.toml", "src/lib.rs")]
    bundle = digest(b"".join(sha256(p.read_bytes()).digest() for p in sources))
    assert bundle == "1dabc26f3ec14d7b51d54a80a555346bc98e27ae732414c853547c2561227a42"
    print("sources", bundle)
    print("probe", digest(PROBE.read_bytes()))
    lib, obj = tmp / "libsiphasher.rlib", tmp / "probe.o"
    run(RUST + ["--edition=2018", "--crate-name", "siphasher", "--crate-type", "rlib",
                "--cfg", 'feature="std"', LIB / "src/lib.rs", "-o", lib], check=True)
    run(RUST + ["--edition=2021", "--crate-type", "lib", "--emit=obj",
                "--extern", f"siphasher={lib}", PROBE, "-o", obj], check=True)
    return obj


def compare(elf, bodies, name, va):
    section = elf.get_section_by_name(".text." + name)
    raw = section.data()
    rel = elf.get_section_by_name(".rela.text." + name)
    symbols = elf.get_section(rel["sh_link"])
    assert elf.get_section(rel["sh_info"]).name == section.name
    refs = []
    for r in rel.iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        off = r["r_offset"]
        assert r["r_info_type"] == 4 and r["r_addend"] == -4 and sym["st_value"] == 0
        assert raw[off-1:off+4] == b"\xe8" + bytes(4)
        refs.append((off, elf.get_section(sym["st_shndx"])))
    off, feed = refs[0]
    assert "4feed" in feed.name and not elf.get_section_by_name(".rela" + feed.name)
    writer = feed.data()
    print(name, f"raw={len(raw)}:{digest(raw)} feed={len(writer)}:{digest(writer)}")
    if name.endswith("128"):
        assert len(raw) == 152 and [x for x, _ in refs] == [124, 142]
        assert "finish128_with_state" in refs[1][1].name
        assert pack("<Q", 0x646f72616e646f83) in raw
        print("reject 128-bit extent, calls feed and finish128_with_state")
        return
    assert len(refs) == 1 and off == 117
    field = pack("<i", WRITER - 4 - (va + off))
    placed = raw[:off] + field + raw[off+4:]
    standard = name in ("standard", "short_std")
    for addr, candidate, expected in [(va, placed, 158), (WRITER, writer, 98)]:
        target = bodies[addr]
        assert len(candidate) == len(target)
        diffs = [i for i, (a, b) in enumerate(zip(candidate, target)) if a != b]
        print(f"{addr:#x} placed={digest(candidate)} differences={len(diffs)}",
              ",".join(map(str, diffs)) or "-")
        assert len(diffs) == (0 if standard else expected)
    if standard:
        assert placed == bodies[va] and writer == bodies[WRITER]
        bad = bytearray(placed)
        bad[off] ^= 1
        assert bad != bodies[va] and va + off + 4 + unpack_from("<i", bad, off)[0] != WRITER
        sibling = 0x47175b0 if va == 0x4717440 else 0x4717440
        other = bodies[sibling]
        sibling_field = pack("<i", WRITER - 4 - (sibling + off))
        wrong = raw[:off] + sibling_field + raw[off+4:]
        assert [i for i, (x, y) in enumerate(zip(wrong, other)) if x != y] == [109]
        print(f"reject flipped rel32 at +{off}, sibling placement differs only +109 "
              f"({wrong[109]} vs {other[109]})")


def main():
    bodies = target_bodies()
    consumers(bodies)
    with TemporaryDirectory(dir="work") as temp:
        with build(Path(temp)).open("rb") as stream:
            elf = ELFFile(stream)
            for name in ("standard", "vendor64", "vendor128", "short_std", "short64", "short128"):
                compare(elf, bodies, name, 0x47175b0 if name.startswith("short") else 0x4717440)
    print("PASS two standard placements and shared writer, four vendor exclusions")


if __name__ == "__main__":
    main()
