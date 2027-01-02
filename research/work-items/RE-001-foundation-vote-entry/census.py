"""RE-001 #3906. Static, repository-root replay of the global vote support entry."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKET = HERE.relative_to(ROOT)
WINDOW_PREFIX = "node115-foundation-vote-support-"
NODE = Path("artifacts/node/115/hl-node")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x2421da0, 0x2421f3f
ENTRY = PACKET / "../RE-001-node115-foundation-l1map-insert-inlined/src"
BASE = Path("src/node115-base/src/l1_map.rs")
BODIES = str(PACKET / "bodies.bin")
CENSUS = str(PACKET / "census.json")
EDGES = [
    (0x8f, 9, "memcpy", 0x64df508),
    (0xd0, 4, "10insert_mut", 0x24ba4d0),
    (0xf1, 9, "memcpy", 0x64df508),
    (0x101, 4, "9tree_vote", 0x26d93a0),
    (0x189, 2, ".rodata.", 0x5ee15f),
    (0x190, 2, ".data.rel.ro.", 0x642faf0),
    (0x19b, 9, "expect_failed", 0x64df770),
]


def build_delta(records, bodies_sha, census_sha):
    row, = records
    if not ((row["start"], row["end"]) == (START, END)):
        raise AssertionError()
    return dict(evidence_sha256={BODIES: bodies_sha, CENSUS: census_sha}, windows=[dict(
        id=WINDOW_PREFIX + "2421da0", component="foundation", target="node115",
        label="base L1Map entry default for global vote support (layout model, 0x2421da0)",
        start=START, end=END, target_body_sha256=row["target_body_sha256"],
        source=dict(path=BODIES, encoding="binary", offset=0, body_sha256=bodies_sha),
        source_kind="first-party Rust rebuild with layout representative vote and support sets",
        boundary_basis="Complete node #115 .text FDE, matched CFI and Rust symbol size, direct call at 0x28b1477",
        evidence=CENSUS, relocations=dict(path=CENSUS, pointer=["records", 0, "relocations"]))])


def digest(b):
    return hashlib.sha256(b).hexdigest()


def displacement(code, offset, start=START):
    return start + offset + 4 + struct.unpack_from("<i", code, offset)[0]


def section_for(elf, relocation):
    sym = elf.get_section_by_name(".symtab").get_symbol(relocation["r_info_sym"])
    return elf.get_section(sym["st_shndx"])


def compile_probe(directory, units):
    from elftools.elf.elffile import ELFFile
    args = ["rustc", "+1.95.0", "--crate-type=lib", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
            "-Copt-level=3", "-Coverflow-checks=yes", f"-Ccodegen-units={units}", "-Crelocation-model=pie",
            "--emit=obj", str(PACKET / "vote.rs"), f"--remap-path-prefix={ENTRY}=base/src"]
    print(" ".join(args), "--out-dir <fresh work directory>")
    subprocess.run(args + ["--out-dir", directory], check=True)
    objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(directory).glob("*.o"))]
    obj, = [o for o in objects if o.get_section_by_name(".text.default_vote")]
    code = obj.get_section_by_name(".text.default_vote").data()
    if not (obj.get_section_by_name(".symtab").get_symbol_by_name("default_vote")[0]["st_size"] == len(code)):
        raise AssertionError()
    return obj, code


def check_object(obj, image, fde):
    symtab = obj.get_section_by_name(".symtab")
    rs = list(obj.get_section_by_name(".rela.text.default_vote").iter_relocations())
    fields = []
    for r, (off, kind, token, dest) in zip(rs, EDGES, strict=True):
        if not ((r["r_offset"], r["r_info_type"], r["r_addend"]) == (off, kind, -4)):
            raise AssertionError()
        sym = symtab.get_symbol(r["r_info_sym"])
        name = sym.name or section_for(obj, r).name
        if not (token in name):
            raise AssertionError()
        print(f"+{off:#x} kind={kind} addend=-4 {name} -> {dest:#x}")
        fields.append(dict(offset=off, kind=kind, width=4, addend=-4))
    if not (section_for(obj, rs[4]).data() == image[0x5ee15f:0x5ee173] == b"Out of bounds access"):
        raise AssertionError()
    loc = section_for(obj, rs[5])
    ptr, = obj.get_section_by_name(".rela" + loc.name).iter_relocations()
    if not ((ptr["r_offset"], ptr["r_info_type"], ptr["r_addend"]) == (0, 1, 0)):
        raise AssertionError()
    if not (section_for(obj, ptr).data()[:24] == b"base/src/l1_map/entry.rs"):
        raise AssertionError()
    if not (loc.data()[8:] == image[0x642daf8:0x642db08] == struct.pack("<QII", 24, 64, 17)):
        raise AssertionError()

    # The FDE initial PC is the third u32. Compare the CIE and range through final CFA op.
    pc, = [r for r in obj.get_section_by_name(".rela.eh_frame").iter_relocations()
           if section_for(obj, r).name == ".text.default_vote"]
    if not ((pc["r_info_type"], pc["r_addend"]) == (2, 0)):
        raise AssertionError()
    frame = obj.get_section_by_name(".eh_frame").data()
    pos = pc["r_offset"] - 8
    u32 = lambda b, i: struct.unpack_from("<I", b, i)[0]
    cie = pos + 4 - u32(frame, pos + 4)
    n = u32(frame, cie) + 4
    if not (frame[cie:cie+n] == image[fde["cie"]:fde["cie"]+n]):
        raise AssertionError()
    target = fde["fde"]
    if not (u32(frame, pos) == u32(image, target) == 52):
        raise AssertionError()
    if not (frame[pos+12:pos+56] == image[target+12:target+56]):
        raise AssertionError()
    print("CIE equal, FDE range and CFA program equal", frame[pos+12:pos+56].hex())
    return fields


def main():
    import elftools
    from elftools.elf.elffile import ELFFile
    sys.path.insert(0, str(ROOT / "tools"))
    from fde_extents import eh_frame_records
    from byte_progress import compare
    if not (__debug__ and Path.cwd() == ROOT):
        raise AssertionError()
    image = NODE.read_bytes()
    if not (digest(image) == SHA):
        raise AssertionError()
    print("RE-001 #3906 Linux x86-64 node #115", SHA)
    print(sys.version.split()[0], "pyelftools", elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    for p in (PACKET / "vote.rs", BASE, ENTRY / "l1_map/entry.rs"):
        print(p, digest(p.read_bytes()))
    elf = ELFFile(io.BytesIO(image))
    text = elf.get_section_by_name(".text")
    if not (text["sh_addr"] <= START < END <= text["sh_addr"] + text["sh_size"]):
        raise AssertionError()
    if not (text["sh_addr"] - text["sh_offset"] == 4096):
        raise AssertionError()
    frames = {f["start"]: f for f in eh_frame_records(image)[1]}
    fde = frames[START]
    if not (fde["end"] == END and fde["lsda"] is None):
        raise AssertionError()
    print("target FDE", fde)
    target = image[START-4096:END-4096]
    for call, destination in [(0x28b146a, 0x2dbb700), (0x28b1477, START)]:
        if not (image[call-4096] == 0xe8 and displacement(image, call-4095, 4096) == destination):
            raise AssertionError()
        print(f"call {call:#x} -> {destination:#x}")
    dynamic = {r["r_offset"]: r for r in elf.get_section_by_name(".rela.dyn").iter_relocations()}
    for slot, dest in [(0x64df770, 0x1680bd0), (0x642faf0, 0x4402cd)]:
        if not (dynamic[slot]["r_info_type"] == 8 and dynamic[slot]["r_addend"] == dest):
            raise AssertionError()
        print(f"RELATIVE {slot:#x} -> {dest:#x}")
    if not (image[0x4402cd:0x4402cd+24] == b"base/src/l1_map/entry.rs"):
        raise AssertionError()
    memcpy = dynamic[0x64df508]
    if not (memcpy["r_info_type"] == 6):
        raise AssertionError()
    if not (elf.get_section_by_name(".dynsym").get_symbol(memcpy["r_info_sym"]).name == "memcpy"):
        raise AssertionError()
    for callee in [0x1680bd0, 0x24ba4d0, 0x26d93a0]:
        end = frames[callee]["end"]
        print(f"callee {callee:#x}..{end:#x}", digest(image[callee-4096:end-4096]))
    for i, units in enumerate([1, 4, 4]):
        with tempfile.TemporaryDirectory(dir="work") as tmp:
            obj, raw = compile_probe(tmp, units)
            print("source", len(raw), digest(raw))
            if not i:
                if not (len(raw) != len(target)):
                    raise AssertionError()
                continue
            fields = check_object(obj, image, fde)
            if i == 1:
                first = raw
            if not (first == raw):
                raise AssertionError()

    def accepts(candidate):
        return (len(candidate) == len(raw) and compare(raw, candidate, fields)["relocation_qualified"]
                and all(displacement(candidate, o) == d for o, _, _, d in EDGES))

    if not (accepts(target) and not accepts(target[:-1]) and not accepts(target + b"\xcc")):
        raise AssertionError()
    for i in range(len(raw)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (not accepts(bad)):
            raise AssertionError()
    stats = compare(raw, target, fields)
    print(stats)
    print("Rejected truncation, extension and one low-bit flip at each byte including all operands")
    record = dict(start=START, end=END, source_offset=0, source_body_sha256=digest(raw), target_body_sha256=digest(target),
                  relocations=fields, destinations=[hex(d) for _, _, _, d in EDGES], comparison=stats)
    out = json.dumps(dict(target_sha256=SHA, records=[record]), indent=2) + "\n"
    if "--write" in sys.argv:
        Path(BODIES).write_bytes(raw)
        Path(CENSUS).write_text(out)
    if not (Path(BODIES).read_bytes() == raw and Path(CENSUS).read_text() == out):
        raise AssertionError()
    print("target", digest(target), "verified", CENSUS, digest(out.encode()))


if __name__ == "__main__":
    main()
