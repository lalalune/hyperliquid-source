"""RE-012 #3927. Run from checkout root with Python 3, without -O."""
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import subprocess
import sys

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

if not __debug__:
    sys.exit("assertions required")

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
start = 0x5659830
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
image = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(image).hexdigest() == digest
print("RE-012 #3927 node #115", digest)
print(sys.version.split()[0], "capstone", cs.__version__, "pyelftools", elftools.__version__)

# This CIE specifies signed PC-relative 32-bit initial location and LSDA.
fde = 0x1367b40
length, delta, pc, size, aug, lsda = unpack_from("<IIiIBi", image, fde)
cie = fde + 4 - delta
assert (length, cie, aug) == (52, 0x103d604, 4)
assert image[cie+8:cie+25].hex() == "017a504c5200017810079b11244b051b1b"
assert (fde + 8 + pc, size) == (start, 369)
landing_table = fde + 17 + lsda
assert landing_table == 0x3bb9b0
print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) LSDA {landing_table:#x}")
for off, slot, dest in [(0xe18a0, 0x64aa928, start), (0xe18b8, 0x64aa930, start),
                        (0x1349b8, 0x64df4a0, 0x635de30)]:
    assert unpack_from("<QQQ", image, off) == (slot, 8, dest)
    print(f"RELATIVE {slot:#x} -> {dest:#x}")

with open("artifacts/node/115/hl-node", "rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    pos = start - text["sh_addr"] + text["sh_offset"]
    target = image[pos:pos+size]
    ro = elf.get_section_by_name(".rodata")
    assert ro["sh_addr"] == ro["sh_offset"]

md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
md.detail = True
ins = {i.address: i for i in md.disasm(target, start)}
assert sum(i.size for i in ins.values()) == size
for addr, i in ins.items():
    if i.group(cs.CS_GRP_JUMP):
        assert i.operands[0].imm in ins
    if i.mnemonic in ("cmp", "je", "jne", "jmp", "call", "ret", "pcmpeqb", "movups"):
        print(f"{addr:x} {i.bytes.hex()} {i.mnemonic} {i.op_str}".rstrip())


def run(*args):
    print(" ".join(map(str, args)), flush=True)
    subprocess.run(args, check=True)


run("rustc", "+1.95.0", "--version")
build = Path("work/rt13c")
run("cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "-j2",
    "--target-dir", build, "--manifest-path", packet/"probe/Cargo.toml", "--", "-Csave-temps")


def objects():
    for path in (build/"release/deps").glob("startup_output_probe-*.node115_startup_output-*.o"):
        with path.open("rb") as stream:
            obj = ELFFile(stream)
            for sec in obj.iter_sections():
                if sec.name.startswith(".text.") and "ReplicaStyleValidator8validate17h" in sec.name:
                    yield obj, sec


def compare(actual, expected, label):
    if actual != expected:
        raise ValueError(label)


def control(actual, expected, label, index):
    bad = bytearray(actual)
    bad[index] ^= 1
    try:
        compare(bad, expected, label)
    except ValueError:
        print("rejected", label, "bit flip at", index)
        return
    raise AssertionError("accepted corruption")


count = 0
for obj, section in objects():
    count += 1
    code = section.data()
    assert len(code) == size
    print("unlinked", sha256(code).hexdigest(), "target", sha256(target).hexdigest())
    table = obj.get_section_by_name(".gcc_except_table." + section.name[6:]).data()
    assert table == image[landing_table:landing_table+16]
    print("LSDA equal", table.hex())
    control(table, image[landing_table:landing_table+16], "landing pad", 7)
    rel = obj.get_section_by_name(".rela" + section.name)
    syms = obj.get_section(rel["sh_link"])
    fields = [(156, 4, 0x5963a10), (173, 2, 0x94a8e6), (185, 2, 0x94a8dc),
              (232, 9, 0x64df4a0), (262, 2, 0x454130), (270, 2, 0x450640),
              (338, 9, 0x64df4a0), (357, 9, 0x64df4a0), (365, 4, 0x63f0a50)]
    mask = set()
    for r, (offset, kind, dest) in zip(rel.iter_relocations(), fields, strict=True):
        assert (r["r_offset"], r["r_info_type"]) == (offset, kind)
        assert start + offset + 4 + unpack_from("<i", target, offset)[0] == dest
        sym = syms.get_symbol(r["r_info_sym"])
        mask.update(range(offset, offset+4))
        if kind == 2:
            base = sym["st_value"] + r["r_addend"] + 4
            data = obj.get_section(sym["st_shndx"]).data()[base:base+16]
            assert ro["sh_addr"] <= dest <= ro["sh_addr"] + ro["sh_size"] - 16
            expected = image[dest:dest+16]
            compare(data, expected, "constant")
            if offset == 185:
                control(data, expected, "diagnostic", 0)
            name = repr(data)
        else:
            name = sym.name
            assert r["r_addend"] == -4
            assert {156: "do_reserve_and_handle", 365: "_Unwind_Resume"}.get(
                offset, "_rjem_sdallocx") in name
        print(f"+{offset} kind={kind} -> {dest:#x} {name}")
    actual, expected = [bytes(b for j, b in enumerate(buf) if j not in mask)
                        for buf in (code, target)]
    compare(actual, expected, "code")
    control(actual, expected, "length branch", 0x2b)
    print("raw equal", sum(a == b for a, b in zip(code, target)), "/ 369",
          "non-relocation equal", len(actual), "/ 333")
assert count == 1, "expected one validator object in work/rt13c"
