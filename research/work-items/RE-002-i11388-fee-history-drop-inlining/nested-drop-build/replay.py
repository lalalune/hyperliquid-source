"""MIT. Full nested fee-history cleanup comparison, static ELF VAs only."""
import contextlib
import hashlib
import io
from pathlib import Path
import runpy
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

assert __debug__
here = Path(__file__).resolve().parent
with contextlib.redirect_stdout(io.StringIO()):
    prior = runpy.run_path(str(here.parent / "dynamic-release/replay.py"))
p = prior["p"]
base = 0x29f1c10
target = p["read"](base, 226)
lsda = p["read"](0x24d658, 17)
print("RE-002 #11388 #115", p["digest"])
print(subprocess.check_output(["rustc", "-Vv"], text=True))
print("target", hex(base), hashlib.sha256(target).hexdigest(), target.hex())
print("target LSDA", lsda.hex())


def build(path, extra, source=here/"probe.rs"):
    subprocess.run(["rustc", "--edition=2021", "-O", "--emit=obj", *extra,
                    str(source), "-o", path], check=True)
    obj = ELFFile(io.BytesIO(path.read_bytes()))
    sym = obj.get_section_by_name(".symtab")
    fn, = sym.get_symbol_by_name("release")
    text = obj.get_section(fn["st_shndx"])
    assert text.name == ".text.release" and fn["st_value"] == 0
    assert fn["st_size"] == len(text.data()) and fn["st_info"]["type"] == "STT_FUNC"
    reloc = obj.get_section_by_name(".rela.text.release")
    assert reloc["sh_info"] == fn["st_shndx"]
    rows = [(r["r_offset"], r["r_info_type"], sym.get_symbol(r["r_info_sym"]).name,
             r["r_addend"]) for r in reloc.iter_relocations()]
    return text.data(), rows, obj.get_section_by_name(".gcc_except_table.release").data()


with tempfile.TemporaryDirectory(dir="work") as root:
    flags = ["-Cllvm-args=-inline-cold-callsite-threshold=1000"]
    before = build(Path(root)/"default.o", [])
    print("default", len(before[0]), before[0].hex(), before[1])
    assert len(before[0]) == 193
    a, b = [build(Path(root)/f"{i}.o", flags) for i in range(2)]
    assert a == b
    # Distinct valid enum domains can generate identical selectors.
    variant = "Other(Box<dyn std::error::Error>)"
    original = (here/"probe.rs").read_text(encoding="utf-8")
    assert original.count(variant) == 1
    alt = Path(root)/"alternate.rs"
    alt.write_text(original.replace(variant, variant+" = 49"), encoding="utf-8")
    assert build(Path(root)/"alternate.o", flags, alt) == a
    alt.write_text(original.replace(variant, variant+", Extra(Box<dyn std::error::Error>) = 49"), encoding="utf-8")
    both = build(Path(root)/"both.o", flags, alt)
    print("37 and 49 separately identical, combined size", len(both[0]), both[0].hex())
    assert len(both[0]) == 243
body, relocs, table = a
print("two builds", flags, len(body), hashlib.sha256(body).hexdigest(), body.hex())
print("object relocations", relocs, "LSDA", table.hex())
print("same-offset raw equal", sum(x == y for x, y in zip(body, target)), "of", len(target))


def match(src, records, sites, verbose=False):
    assert len(src) == 224
    assert records == [(i, 9, "_rjem_sdallocx", -4) for i in (99, 167, 212)] + [
        (220, 4, "_Unwind_Resume", -4)]
    # Each call-site table has three entries, one cleanup and no action.
    assert sites == bytes.fromhex("ffff010d007700007705ab01007c640000000000")
    assert lsda == bytes.fromhex("ffff010d007900007905ad01007e640000")
    decoder = p["decoder"]
    left = list(decoder.disasm(src, 0))
    right = list(decoder.disasm(target, base))
    assert sum(i.size for i in left) == 224 and sum(i.size for i in right) == 226
    assert len(left)+1 == len(right)
    fields = {off: 0x64df4a0 if kind == 9 else 0x63f0a50 for off, kind, _, _ in records}
    count = 0
    for i in left:
        off = i.address
        j = right[count]
        count += 1
        assert j.address == base+off+(2 if off > 84 else 0)
        if verbose:
            print(hex(off), i.bytes.hex(), hex(j.address), j.bytes.hex(), (j.mnemonic+" "+j.op_str).rstrip())
        if off == 84:
            k = right[count]
            count += 1
            assert (i.mnemonic, j.mnemonic, k.mnemonic) == ("jle", "js", "je")
            assert int(i.op_str, 0) == 30
            assert int(j.op_str, 0) == int(k.op_str, 0) == base+30
            if verbose:
                print("extra", hex(k.address), k.bytes.hex(), k.mnemonic, k.op_str)
        elif off in (12, 131):
            assert i.mnemonic == j.mnemonic
            dest = int(i.op_str, 0)
            assert int(j.op_str, 0) == base+dest+(2 if dest > 84 else 0)
        elif off+i.size-4 in fields:
            dest = fields.pop(off+i.size-4)
            assert i.bytes[:-4] == j.bytes[:-4] and i.bytes[-4:] == bytes(4)
            actual = j.address+j.size+j.disp if j.disp_size else int(j.op_str, 0)
            assert actual == dest
            if verbose:
                print("destination", hex(actual))
        else:
            assert i.bytes == j.bytes
    assert not fields and count == len(right)


match(*a, verbose=True)
# TEST RSI,RSI clears OF. Check every feasible (SF,ZF) pair.
for size in (0, 1, 2**63-1, 2**63, 2**64-1):
    sf, zf, of = size >= 2**63, size == 0, False
    assert (zf or sf != of) == (sf or zf)
    print("skip", size, sf or zf)
for off in (13, 16, 84, 132, 171, 210):
    bad = bytearray(body)
    bad[off] ^= 1
    p["reject"](hex(off), match, bad, relocs, table)
p["reject"]("missing relocation", match, body, relocs[:-1], table)
p["reject"]("wrong cleanup", match, body, relocs, table.replace(b'\xab', b'\xaa'))
