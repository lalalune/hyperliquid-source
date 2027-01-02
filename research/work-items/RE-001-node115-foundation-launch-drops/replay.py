"""RE-001 #3906. Rebuild and compare two named-launch drop functions offline."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
import sys

import capstone
import elftools
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records
from vaults_registry_i3925 import load, upsert_windows

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SHARD = "research/byte-windows/fp-foundation.json"
CASES = [
    # Rust stem, launch, vtable, drop range, poll, size, name
    ("updater", 0x5a79380, 0x64b8e18, 0x5a3c960, 0x5a3ca86, 0x5a794a0, 224,
     b"override fraction updater"),
    ("task", 0x5a7b160, 0x64b8eb0, 0x5a5cd10, 0x5a5cdbc, 0x5a7b2c0, 552,
     b"consensus out_recver"),
]
# Object symbol fragment -> (target PC-relative destination, optional RELATIVE addend)
BINDINGS = {
    "slow_a": (0x64dfdb8, 0x5ce86d0), "slow_b": (0x64dfdc8, 0x5ce8da0),
    "slow_capture": (0x64e7250, 0x5a8cdb0), "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "_Unwind_Resume": (0x63f0a50, None),
    "launch..Entry$": (0x5a52490, None), "launch..Channel$": (0x5a50500, None),
    "launch..Head$": (0x5a572a0, None), "launch..Tail$": (0x5a4e800, None),
    "launch..Links$": (0x5a3aaf0, None),
}


def digest(data):
    return sha256(data).hexdigest()


def compile_probe():
    flags = ["rustc", "+1.95.0", "--edition", "2024", "--target", "x86_64-unknown-linux-gnu",
             "-O", "-C", "overflow-checks=yes", "-C", "relocation-model=pie",
             "--crate-type", "lib", "--emit", "obj", str(HERE / "launch.rs")]
    print(subprocess.check_output(flags[:2] + ["-V"], text=True).strip(),
          "pyelftools", elftools.__version__, "capstone", capstone.__version__)
    print("launch.rs", digest((HERE / "launch.rs").read_bytes()))
    Path("work").mkdir(exist_ok=True)
    builds = []
    for i in range(2):
        path = Path(f"work/re001-launch-{i}.o")
        print(*flags, "-o", path)
        subprocess.run(flags + ["-o", path], check=True)
        builds.append(path.read_bytes())
        print("object", digest(builds[-1]))
    if not (builds[0] == builds[1]):
        raise AssertionError()
    return ELFFile(BytesIO(builds[0]))


def unwind(obj, section, image, row):
    # Match both relocations of this zPLR FDE, not just its length.
    eh = obj.get_section_by_name(".eh_frame").data()
    reloc = obj.get_section_by_name(".rela.eh_frame")
    syms = obj.get_section(reloc["sh_link"])
    links = {r["r_offset"]: syms.get_symbol(r["r_info_sym"])["st_shndx"]
             for r in reloc.iter_relocations() if r["r_info_type"] == 2 and r["r_addend"] == 0}
    pc, = [off for off, idx in links.items() if obj.get_section(idx).name == section.name]
    table = obj.get_section(links[pc + 9])
    if not (table.name == section.name.replace(".text.", ".gcc_except_table.")):
        raise AssertionError()
    lsda = table.data()
    if not (image[row["lsda"]:row["lsda"] + len(lsda)] == lsda):
        raise AssertionError()
    base = row["fde"]
    length, = struct.unpack_from("<I", eh, pc - 8)
    if not (length == struct.unpack_from("<I", image, base)[0]):
        raise AssertionError()
    if not (eh[pc+4:pc+9] == image[base+12:base+17]):
        raise AssertionError()
    cfi = eh[pc+13:pc-4+length]
    if not (cfi and cfi == image[base+21:base+4+length]):
        raise AssertionError()
    print("FDE", hex(base), "CFI", cfi.hex(), "LSDA", hex(row["lsda"]), lsda.hex())


def compare(obj, section, start, target):
    source = section.data()
    if not (len(source) == len(target)):
        raise AssertionError()
    rows, bindings, mask = [], [], set()
    rela = obj.get_section_by_name(".rela" + section.name)
    symbols = obj.get_section(rela["sh_link"])
    for r in rela.iter_relocations():
        off, kind = r["r_offset"], r["r_info_type"]
        symbol = symbols.get_symbol(r["r_info_sym"]).name
        (dest, slot), = [v for k, v in BINDINGS.items() if k in symbol]
        if not (r["r_addend"] == -4 and source[off:off+4] == bytes(4)):
            raise AssertionError()
        if slot is None:
            if not (kind == 4 and source[off-1] in (0xe8, 0xe9)):
                raise AssertionError()
        else:
            if not (kind == 9 and source[off-2:off] == b"\xff\x15"):
                raise AssertionError()
        rows.append(dict(offset=off, kind=kind, width=4, addend=-4))
        bindings.append(dict(symbol=symbol, destination=dest, relative_addend=slot))
        mask.update(range(off, off+4))
        print(f"+{off:#x} kind={kind} {symbol} -> {dest:#x}", hex(slot) if slot else "direct")
    if not (len(mask) == 4*len(rows)):
        raise AssertionError()

    def same(body):
        return (len(body) == len(source)
                and all(a == b for i, (a, b) in enumerate(zip(source, body)) if i not in mask)
                and all(start + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0]
                        == b["destination"] for r, b in zip(rows, bindings)))

    if not (same(target) and not same(target[:-1]) and not same(target + b"\xcc")):
        raise AssertionError()
    for i in range(len(target)):
        mutated = bytearray(target)
        mutated[i] ^= 1
        if not (not same(mutated)):
            raise AssertionError()
    raw = sum(a == b for a, b in zip(source, target))
    print("raw", raw, "/", len(source), "unmasked equal", len(source)-len(mask),
          "mutations rejected", len(target), "plus short and long")
    return dict(raw_equal_bytes=raw, unmasked_equal_bytes=len(source)-len(mask),
                relocations=rows, bindings=bindings)


def replay():
    image = Path("artifacts/node/115/hl-node").read_bytes()
    if not (digest(image) == SHA):
        raise AssertionError()
    print("RE-001 #3906 node115", SHA)
    obj = compile_probe()
    elf = ELFFile(BytesIO(image))
    segments = [s for s in elf.iter_segments() if s["p_type"] == "PT_LOAD"]

    def read(va, n):
        off, = [s["p_offset"] + va - s["p_vaddr"] for s in segments
                if s["p_vaddr"] <= va and va+n <= s["p_vaddr"] + s["p_filesz"]]
        return image[off:off+n]

    for name in (".gcc_except_table", ".eh_frame"):
        sec = elf.get_section_by_name(name)
        if not (sec["sh_addr"] == sec["sh_offset"]):
            raise AssertionError()
    frames = {r["start"]: r for r in eh_frame_records(image)[1]}
    rel = elf.get_section_by_name(".rela.dyn")
    slots = {a: addend for a, info, addend in struct.iter_unpack("<QQq", rel.data()) if info == 8}
    if not (read(0x63f0a50, 6) == bytes.fromhex("ff2522d70f00")):
        raise AssertionError()
    plt = elf.get_section_by_name(".rela.plt")
    imp, = [r for r in plt.iter_relocations() if r["r_offset"] == 0x64ee178]
    if not (elf.get_section(plt["sh_link"]).get_symbol(imp["r_info_sym"]).name == "_Unwind_Resume"):
        raise AssertionError()
    for dest, final in BINDINGS.values():
        if final:
            if not (slots[dest] == final):
                raise AssertionError()
        if not ((final or dest) in frames or dest == 0x63f0a50):
            raise AssertionError()

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    records, blob = [], b""
    for stem, wrapper, vt, start, end, poll, size, name in CASES:
        if not (slots[vt] == start and slots[vt+24] == poll and poll in frames):
            raise AssertionError()
        if not (struct.unpack("<QQ", read(vt+8, 16)) == (size, 8)):
            raise AssertionError()
        refs = {}
        for ins in md.disasm(read(wrapper, frames[wrapper]["end"]-wrapper), wrapper):
            if ins.mnemonic == "lea" and ins.operands[1].mem.base == capstone.x86.X86_REG_RIP:
                refs.setdefault(ins.address + ins.size + ins.disp, []).append(hex(ins.address))
            if ins.mnemonic == "call" and ins.operands[0].type == capstone.x86.X86_OP_IMM:
                refs.setdefault(ins.operands[0].imm, []).append(hex(ins.address))
        literal, = [v for v in refs if read(v, len(name)) == name]
        print(name.decode(), "vtable", hex(vt), refs[vt], "name", hex(literal), refs[literal],
              "direct drop", refs[start], "poll", hex(poll), "layout", size, 8)
        row = frames[start]
        if not (row["end"] == end and read(end, 1) == b"\xcc"):
            raise AssertionError()
        target = read(start, end-start)
        sym, = [s for s in obj.get_section_by_name(".symtab").iter_symbols()
                if "drop_in_place" in s.name and f"launch..{stem}.." in s.name]
        section = obj.get_section(sym["st_shndx"])
        if not (sym["st_value"] == 0 and sym["st_size"] == section.data_size):
            raise AssertionError()
        print(hex(start), hex(end), "target", digest(target), "object body", digest(section.data()))
        unwind(obj, section, image, row)
        result = compare(obj, section, start, target)
        records.append(dict(start=start, end=end, label=name.decode(), symbol=sym.name,
                            source_offset=len(blob), source_body_sha256=digest(section.data()),
                            target_body_sha256=digest(target), **result))
        blob += section.data()
    return records, blob


def main():
    if not __debug__ or sys.argv[1:] not in ([], ["--register"]):
        raise SystemExit("Use python3 replay.py [--register] with assertions enabled")
    records, blob = replay()
    ev, bodies = HERE / "windows.json", HERE / "bodies.bin"
    doc = dict(target_sha256=SHA, records=records)
    outputs = {ev: (json.dumps(doc, indent=2) + "\n").encode(), bodies: blob}
    pins = {str(k): digest(v) for k, v in outputs.items()}
    rows = []
    for i, r in enumerate(records):
        rows.append(dict(id=f'node115-foundation-launch-drop-{r["start"]:x}',
                         label=f'core drop_in_place for "{r["label"]}" launch future (layout witness)',
                         component="foundation", dependency="rust-core", target="node115",
                         start=r["start"], end=r["end"], target_body_sha256=r["target_body_sha256"],
                         source=dict(path=str(bodies), encoding="binary", offset=r["source_offset"],
                                     body_sha256=r["source_body_sha256"]),
                         source_kind="rustc 1.95.0 object, layout-equivalent async drop glue",
                         boundary_basis="Complete .text FDE with vtable and direct launch cleanup xrefs",
                         evidence=str(ev), relocations=dict(path=str(ev), pointer=["records", i, "relocations"])))
    registry = load()
    for r in rows:
        for w in registry["windows"]:
            if w["target"] == "node115" and w["start"] < r["end"] and w["end"] > r["start"]:
                if not (r == w):
                    raise AssertionError(w["id"])
    if "--register" in sys.argv:
        for path, data in outputs.items():
            path.write_bytes(data)
        upsert_windows(rows, shard=SHARD, evidence=pins)
    else:
        if not (all(path.read_bytes() == data for path, data in outputs.items())):
            raise AssertionError()
        if not (all(registry["evidence_sha256"][k] == v for k, v in pins.items())):
            raise AssertionError()
        if not (all(row in registry["windows"] for row in rows)):
            raise AssertionError()
    print("verified", len(rows), "rust-core windows", len(blob), "bytes")


if __name__ == "__main__":
    main()
