"""Run from repository root. Only the independent Rust test is executed."""
import hashlib
import json
import struct
import subprocess as sp
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile

packet = Path(__file__).resolve().parent.relative_to(Path.cwd())
node = Path("artifacts/node/115/hl-node")
sha = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
start, end = 0x421a680, 0x421a732
if not __debug__:
    raise RuntimeError("Run with assertions enabled")
with node.open("rb") as f:
    if hashlib.file_digest(f, "sha256").hexdigest() != sha:
        raise ValueError("wrong target")
    elf = ELFFile(f)

    def read(section, va, size):
        s = elf.get_section_by_name(section)
        offset = va - s["sh_addr"]
        assert 0 <= offset <= s["sh_size"] - size
        f.seek(s["sh_offset"] + offset)
        return f.read(size)

    target = read(".text", start, end - start)
    constants = {a: read(".rodata", a, 16) for a in (0x451390, 0x450f20)}
    for site in (0x2c352f4, 0x557975b, 0x557babb):
        assert read(".text", site, 6) == b"\xff\x15" + struct.pack("<i", 0x64e7b70-site-6)

def selected(flags, markers):
    with sp.Popen(["readelf", flags, node], stdout=sp.PIPE, text=True) as proc:
        rows = [line.strip() for line in proc.stdout if any(m in line for m in markers)]
    assert proc.returncode == 0
    return rows

fde, = selected("-wf", ["pc=000000000421a680"])
assert fde.endswith("pc=000000000421a680..000000000421a732")
slots = selected("-rW", ["00000000064e7b70 ", "00000000064dfb50 "])
assert any(r.split()[2:] == ["R_X86_64_RELATIVE", "421a680"] and
           int(r.split()[0], 16) == 0x64e7b70 for r in slots)
assert any(r.split()[2] == "R_X86_64_GLOB_DAT" and r.split()[4] == "memcmp@GLIBC_2.2.5"
           and int(r.split()[0], 16) == 0x64dfb50 for r in slots)

with tempfile.TemporaryDirectory(dir="work") as tmp:
    base = ["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
            packet / "predicate.rs"]
    test = Path(tmp) / "tests"
    obj = Path(tmp) / "probe.o"
    sp.run(base + ["--test", "-o", test], check=True)
    sp.run([test], check=True)
    sp.run(base + ["--crate-type", "lib", "--emit=obj", "-o", obj], check=True)
    with obj.open("rb") as f:
        e = ELFFile(f)
        symbols = e.get_section_by_name(".symtab")
        fn, = symbols.get_symbol_by_name("is_system_address")
        body = e.get_section(fn["st_shndx"]).data()
        assert fn["st_value"] == 0 and fn["st_size"] == len(body) == len(target)
        relocs = []
        destinations = [0x451390, 0x450f20, 0x64dfb50, 0x64dfb50]
        for r in e.get_section_by_name(".rela.text.is_system_address").iter_relocations():
            sym = symbols.get_symbol(r["r_info_sym"])
            dest = destinations[len(relocs)]
            if r["r_info_type"] == 2:
                off = sym["st_value"]
                assert e.get_section(sym["st_shndx"]).data()[off:off+16] == constants[dest]
            else:
                assert sym.name == "memcmp" and sym["st_shndx"] == "SHN_UNDEF"
            relocs.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                               addend=r["r_addend"], symbol=sym.name))
assert [(r["offset"], r["kind"], r["addend"]) for r in relocs] == [
    (13, 2, -4), (21, 2, -4), (131, 9, -4), (154, 9, -4)]

def compare(code, refs):
    linked = bytearray(code)
    for r, addr in zip(relocs, refs, strict=True):
        i = r["offset"]
        struct.pack_into("<i", linked, i, addr + r["addend"] - (start + i))
    return [i for i in range(len(target)) if linked[i] != target[i]]

assert not compare(body, destinations)
bad = bytearray(body)
bad[0x60] ^= 1
raw = [i for i, (a, b) in enumerate(zip(body, target)) if a != b]
log = [fde, *slots, f"raw differing offsets {raw}", "outside RELA 162/162, rebound 178/178"]
for name, code, refs in [
        ("upper index mutation", bad, destinations),
        ("swapped SIMD constants", body, destinations[1::-1] + destinations[2:]),
        ("second GOT slot +8", body, destinations[:3] + [destinations[3]+8])]:
    diff = compare(code, refs)
    assert diff
    log.append(f"{name} rejected at {diff}")

def digest(b):
    return hashlib.sha256(b).hexdigest()

evidence = str(packet / "records.json")
records = dict(target_sha256=sha, start=start, end=end, relocations=relocs,
               destinations=destinations, raw_differences=raw)
row = dict(id="node115-l1-shared-system-address-421a680", component="l1-shared",
           target="node115", start=start, end=end, target_body_sha256=digest(target),
           label="System address equality and token index range (0x421a680)",
           source_kind="first-party clean-room rebuild", evidence=evidence,
           boundary_basis="Complete node #115 .text FDE and rustc 1.95.0 function symbol",
           source=dict(path=str(packet / "body.bin"), encoding="binary", offset=0,
                       length=len(body), body_sha256=digest(body)),
           relocations=dict(path=evidence, pointer=["relocations"]))

def encode(data):
    return (json.dumps(data, indent=2, sort_keys=True) + "\n").encode()

outputs = {"body.bin": body, "records.json": encode(records),
           "generated-candidate.json": encode(dict(schema_version=1, windows=[row])),
           "comparison.log": ("\n".join(log) + "\n").encode()}
print(*log, sep="\n")
for name, data in outputs.items():
    assert (packet / name).read_bytes() == data, name
