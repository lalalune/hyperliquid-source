"""Link the BLST portable server.c object and compare its entire live text on node #115."""
import argparse
from collections import Counter
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ARCHIVE = "c20659f9bbee16cbbd2f7393e40ab6309f5a98f76a2eb57a995ec508b72387fe"
FLAGS = ["-O2", "-fPIC", "-m64", "-fdata-sections", "-ffunction-sections", "-mno-avx",
         "-fno-builtin", "-D__BLST_PORTABLE__"]
ROOTS = """
blst_p1_cneg blst_p1_to_affine blst_p1_from_affine blst_p1_affine_on_curve
blst_p1_uncompress blst_p1_add_or_double blst_p1_add_or_double_affine blst_p1_double
blst_p1_mult blst_map_to_g1 blst_p1_affine_in_g1
blst_p2_cneg blst_p2_to_affine blst_p2_from_affine blst_p2_affine_on_curve
blst_p2_uncompress blst_p2_add_or_double blst_p2_add_or_double_affine blst_p2_double
blst_p2_mult blst_map_to_g2 blst_p2_affine_in_g2
blst_fp12_mul blst_fp12_is_one blst_fp12_one blst_miller_loop blst_final_exp
blst_p1s_mult_pippenger_scratch_sizeof blst_p1s_tile_pippenger blst_p1s_mult_pippenger
blst_p2s_mult_pippenger_scratch_sizeof blst_p2s_tile_pippenger blst_p2s_mult_pippenger
blst_scalar_fr_check blst_fp_from_bendian blst_bendian_from_fp blst_scalar_from_bendian
""".split()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def elf(path):
    return ELFFile(BytesIO(path.read_bytes()))


def read(section, address, size):
    offset = address - section["sh_addr"]
    require(0 <= offset and offset + size <= section["sh_size"], section.name + " bounds")
    start = section["sh_offset"] + offset
    return section.stream.getbuffer()[start:start+size].tobytes()


def unique(section, value):
    data = section.data()
    offset = data.find(value)
    require(len(value) and offset >= 0 and data.find(value, offset + 1) < 0, "missing or repeated anchor")
    return section["sh_addr"] + offset


def functions(obj):
    return {s.name: s for s in obj.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC"}


def stack_plt(node):
    dyn, plt = node.get_section_by_name(".dynsym"), node.get_section_by_name(".plt")
    row, = [r for r in node.get_section_by_name(".rela.plt").iter_relocations()
            if dyn.get_symbol(r["r_info_sym"]).name == "__stack_chk_fail"]
    require(row["r_info_type"] == 7, "expected JUMP_SLOT")
    slot = row["r_offset"]
    base = plt["sh_addr"]
    entry, = [k for k in range(base, base + plt["sh_size"], 16)
              if read(plt, k, 6) == b"\xff\x25" + struct.pack("<i", slot - k - 6)]
    return entry


def assembly_layout(node, asm):
    """Only unmeasured assembly references provide the CPU feature word address."""
    text = asm.get_section_by_name(".text")
    native = node.get_section_by_name(".text")
    symbols = asm.get_section_by_name(".symtab")
    anchor = functions(asm)["ctx_inverse_mod_384"]
    off, size = anchor["st_value"], anchor["st_size"]
    relocs = list(asm.get_section_by_name(".rela.text").iter_relocations())
    require(size == 3316 and not any(off <= r["r_offset"] < off + size for r in relocs),
            "expected relocation-free inverse")
    code = unique(native, text.data()[off:off+size]) - off
    constants = unique(node.get_section_by_name(".rodata"), asm.get_section_by_name(".rodata").data())
    refs = []
    for row in relocs:
        if symbols.get_symbol(row["r_info_sym"]).name == "__blst_platform_cap":
            require(row["r_info_type"] == 2, "expected PC32 assembly reference")
            p = code + row["r_offset"]
            delta, = struct.unpack("<i", read(native, p, 4))
            refs.append(p + delta - row["r_addend"])
    cap, = set(refs)
    bss = node.get_section_by_name(".bss")
    require(len(refs) == 21 and cap % 4 == 0 and
            bss["sh_addr"] <= cap <= bss["sh_addr"] + bss["sh_size"] - 4, "CPU feature references")
    return dict(assembly=code, assembly_constants=constants, bss=cap)


def link(work, lld, text, constants, assembly, assembly_constants, bss, plt):
    script = work / "layout.ld"
    script.write_text(f"""
__stack_chk_fail = {plt:#x};
SECTIONS {{
 .rodata {constants:#x} : {{ server.o(.rodata .rodata.*) }}
 .aro {assembly_constants:#x} : {{ assembly.o(.rodata) }}
 .text {text:#x} : {{ server.o(.text .text.*) }}
 .asm {assembly:#x} : {{ assembly.o(.text) }}
 .bss {bss:#x} : {{ *(.bss*) *(COMMON) }}
 /DISCARD/ : {{ *(.eh_frame .comment .note.* .init_array*) }}
}}
""", encoding="utf-8")
    subprocess.run([lld, "-flavor", "gnu", "-T", script, "--gc-sections", "-e", "0",
                    "-o", "server.elf", "server.o", "assembly.o", *("-u"+root for root in ROOTS)],
                   cwd=work, check=True)
    return elf(work / "server.elf")


def placements(node, server, asm, work, lld):
    # Provisional C addresses suffice for computing retained section offsets.
    layout = dict(text=0x2000000, constants=0x100000, plt=stack_plt(node), **assembly_layout(node, asm))
    provisional = link(work, lld, **layout)
    syms = functions(provisional)
    require(set(ROOTS) <= syms.keys(), "missing BLST export")
    bases = set()
    for name in ("get_wval_limb", "blst_p1s_mult_pippenger_scratch_sizeof",
                 "blst_p2s_mult_pippenger_scratch_sizeof"):
        section = ".text." + name
        require(server.get_section_by_name(".rela"+section) is None, "relocated anchor")
        body = server.get_section_by_name(section).data()
        start = unique(node.get_section_by_name(".text"), body)
        bases.add(start - (syms[name]["st_value"] - layout["text"]))
    layout["text"], = bases
    storage = provisional.get_section_by_name(".rodata").data()
    layout["constants"] = unique(node.get_section_by_name(".rodata"), storage)
    return layout


def describe(linked, server, code, frames):
    """Read the old census after linking, solely to associate prior candidate hashes."""
    old = json.loads((PACKET.parent / "RE-002-node115-vendor-census/census.json").read_bytes())
    prior = {r["start"]:r for r in old["records"] if r["crate"] == "blst" and
             r["member"].endswith("-server.o")}
    native = functions(server)
    base = linked.get_section_by_name(".text")["sh_addr"]
    expected = {(f["start"], f["end"]) for f in frames if base <= f["start"] < base+len(code)}
    rows = []
    kinds = Counter()
    end = base
    for name, sym in sorted(functions(linked).items(), key=lambda kv: kv[1]["st_value"]):
        start, size = sym["st_value"], sym["st_size"]
        if not base <= start < base+len(code):
            continue
        offset = start - base
        require(start >= end and code[end-base:offset] == b"\xcc" * (start-end), "padding")
        end = start + size
        require((start, end) in expected, "unexpected symbol extent")
        expected.remove((start, end))
        source = server.get_section(native[name]["st_shndx"])
        raw = source.data()
        require(size == len(raw) == native[name]["st_size"] and native[name]["st_value"] == 0,
                "object function length")
        fields = server.get_section_by_name(".rela"+source.name)
        relocations = [r["r_info_type"] for r in fields.iter_relocations()] if fields else []
        kinds.update(relocations)
        body = code[offset:offset+size]
        if start in prior:
            record = prior.pop(start)
            require(end == record["end"] and digest(raw) == record["source_body_sha256"]
                    and digest(body) == record["target_body_sha256"], "prior candidate disagreement")
            identifier = f"node115-vendor-{start:x}"
        else:
            identifier = f"node115-blst-server-{start:x}"
        rows.append(dict(id=identifier, symbol=name, start=start, end=end, offset=offset,
                         sha256=digest(body), unlinked_sha256=digest(raw),
                         before_raw_equal_bytes=sum(a == b for a,b in zip(raw,body,strict=True)),
                         relocations=len(relocations)))
    require(len(rows) == 136 and not expected and not prior and end == base+len(code), "FDE inventory")
    return rows, dict(sorted(kinds.items()))


def compare(args, work):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET and digest(args.crate.read_bytes()) == ARCHIVE, "input digest")
    with tarfile.open(args.crate, "r:gz") as archive:
        archive.extractall(work, filter="data")
    crate = work / "blst-0.3.17"
    vcs = json.loads((crate / ".cargo_vcs_info.json").read_bytes())["git"]["sha1"]
    for source, obj in (("src/server.c", "server.o"), ("build/assembly.S", "assembly.o")):
        subprocess.run([args.cc, *FLAGS, "-c", crate/"blst"/source, "-o", work/obj], check=True)
    node, server, asm = ELFFile(BytesIO(image)), elf(work/"server.o"), elf(work/"assembly.o")
    layout = placements(node, server, asm, work, args.lld)
    linked = link(work, args.lld, **layout)
    results = {}
    for section, key, target in ((".text","text",".text"), (".rodata","constants",".rodata"),
                                 (".asm","assembly",".text"), (".aro","assembly_constants",".rodata")):
        output = linked.get_section_by_name(section)
        raw = output.data()
        address = layout[key]
        require(output["sh_addr"] == address and
                raw == read(node.get_section_by_name(target), address, len(raw)), key + " mismatch")
        results[key] = dict(start=address, end=address+len(raw), bytes=len(raw), sha256=digest(raw))
    code = linked.get_section_by_name(".text").data()
    _, frames = eh_frame_records(image)
    rows, kinds = describe(linked, server, code, frames)
    controls = {}
    for key, delta in (("constants", -32), ("assembly", 64), ("plt", 16), ("bss", 4)):
        wrong = layout.copy()
        wrong[key] += delta
        mutated = link(work, args.lld, **wrong).get_section_by_name(".text").data()
        changes = [i for i,(a,b) in enumerate(zip(code,mutated,strict=True)) if a != b]
        require(changes, "wrong placement passed")
        controls[key] = dict(wrong_address=wrong[key], mismatches=len(changes), offsets=changes)
    report = dict(target_sha256=TARGET, archive_sha256=ARCHIVE, vcs=vcs, flags=FLAGS, roots=ROOTS,
                  layout=layout, results=results, relocation_kinds=kinds, controls=controls, records=rows)
    return {"linked-code.bin":code, "linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("crate", type=Path)
    parser.add_argument("--cc", required=True)
    parser.add_argument("--lld", required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        outputs = compare(args, Path(tmp))
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
