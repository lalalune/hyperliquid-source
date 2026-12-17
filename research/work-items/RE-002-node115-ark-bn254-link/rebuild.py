"""Link selected post-ThinLTO arkworks operations from the locked sv2 harness."""
import argparse
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
WAVE = "RE-002-node115-thinlto-wave2-census/census.json"
FORKS = "RE-002-node115-zforks-wave2-byte-matches/records.json"
LOCK = "RE-002-node115-thinlto-std-vendor-census/sv2/Cargo.lock"
UNWRAP = "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed"
STARTS = (
    0x5bef960, 0x5bf23e0, 0x5bf2c30, 0x5bf3f60, 0x5bf4930, 0x5bf8920, 0x5bfb5c0,
    0x5c03ce0, 0x5c04400, 0x5c11150, 0x5c1f740, 0x5c22040, 0x5c26360, 0x5c26470,
    0x5c26570, 0x5c29b40, 0x5c2db30, 0x5c34480, 0x5c34970, 0x5c37330, 0x5c3a3e0,
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(data):
    return sha256(data).hexdigest()


def read(section, va, size):
    offset = va - section["sh_addr"]
    require(0 <= offset and offset+size <= section["sh_size"], "section bounds")
    start = section["sh_offset"] + offset
    return section.stream.getbuffer()[start:start+size].tobytes()


def load_objects(deps):
    candidates = defaultdict(list)
    symbols = {}
    sources = sorted(deps.glob("thinlto_sv2-*.revm_precompile-*.revm_precompile.*.rcgu.o.rcgu.o"))
    require(len(sources) == 16, "expected 16 post-ThinLTO revm_precompile codegen units")
    for path in sources:
        obj = ELFFile(BytesIO(path.read_bytes()))
        obj.filename = path.name
        for symbol in obj.get_section_by_name(".symtab").iter_symbols():
            if not isinstance(symbol["st_shndx"], int):
                continue
            if symbol.name:
                symbols[symbol.name] = (obj, symbol)
            if symbol["st_info"]["type"] != "STT_FUNC" or "ark_ff" not in symbol.name:
                continue
            section = obj.get_section(symbol["st_shndx"])
            require(symbol["st_value"] == 0 and symbol["st_size"] == section["sh_size"],
                    "expected one function per section")
            candidates[digest(section.data())].append((obj, symbol))
    return candidates, symbols


def source_fields(obj, symbol):
    section = obj.get_section(symbol["st_shndx"])
    table = obj.get_section_by_name(".symtab")
    relocations = obj.get_section_by_name(".rela" + section.name)
    return [(r["r_offset"], r["r_info_type"], r["r_addend"], table.get_symbol(r["r_info_sym"]))
            for r in relocations.iter_relocations()] if relocations else []


def function_va(obj, symbol, caller, text, by_length):
    """Find complete FDEs equal outside this independent callee's object relocations."""
    raw = obj.get_section(symbol["st_shndx"]).data()
    fixed = bytearray(raw)
    fields = source_fields(obj, symbol)
    for off, kind, _, _ in fields:
        require(kind in (2, 4, 9) and fixed[off:off+4] == bytes(4), "callee field")
    hits = []
    for address in by_length[len(raw)]:
        candidate = bytearray(read(text, address, len(raw)))
        for off, _, _, _ in fields:
            candidate[off:off+4] = bytes(4)
        if candidate == fixed:
            hits.append(address)
    require(hits, "no matching callee " + symbol.name)
    # A local ThinLTO copy occurs later in the same unit than this inverse.
    # For distinct copies of other helpers, try the closest available body.
    if ".llvm." in symbol.name and "6square17" in symbol.name:
        va, = [addr for addr in hits if addr > caller]
    else:
        va = min(hits, key=lambda addr: abs(addr-caller))
    return va, sorted(hits)


def import_slots(node, slots, text):
    dyn = node.get_section_by_name(".dynsym")
    memcpy, = [r["r_offset"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
               if r["r_info_type"] == 6 and dyn.get_symbol(r["r_info_sym"]).name == "memcpy"]
    records = json.loads((PACKET.parent / "RE-002-node115-std-census/census.json").read_bytes())["records"]
    row, = [r for r in records if r["symbol"] == UNWRAP]
    body = read(text, row["start"], row["end"]-row["start"])
    require(digest(body) == row["target_body_sha256"], "core option helper digest")
    got = node.get_section_by_name(".got")
    unwrap, = [k for k,v in slots.items() if v == row["start"] and
               got["sh_addr"] <= k < got["sh_addr"]+got["sh_size"]]
    return {"memcpy":memcpy, UNWRAP:unwrap}


def location_va(obj, section, ro, robase, relro, slots):
    """Match the public crate suffix and compiled source line and column."""
    entry, = obj.get_section_by_name(".rela"+section.name).iter_relocations()
    require(entry["r_info_type"] == 1 and entry["r_offset"] == 0, "source pointer relocation")
    origin = obj.get_section_by_name(".symtab").get_symbol(entry["r_info_sym"])
    pos = origin["st_value"] + entry["r_addend"]
    pointer, size, line, col = struct.unpack("<QQII", section.data())
    path = obj.get_section(origin["st_shndx"]).data()[pos:pos+size]
    suffix = b"/ark-ff-0.5.0/src/fields/models/cubic_extension.rs"
    require(pointer == 0 and path.endswith(suffix), "expected cubic extension path")
    vendored = b"/z_vendor"+suffix
    end = ro.index(vendored+b"\0") + len(vendored)
    start = ro.rindex(b"\0", 0, end)+1
    record = struct.pack("<QQII", 0, end-start, line, col)
    address, = [k for k,v in slots.items() if v == robase+start and
                relro["sh_addr"] <= k <= relro["sh_addr"]+relro["sh_size"]-24 and
                read(relro, k, len(record)) == record]
    return address, f"cubic_extension.rs:{line}:{col}"


def literal_va(obj, symbol, symbols, ro, robase, relro, slots):
    if not isinstance(symbol["st_shndx"], int):
        obj, symbol = symbols[symbol.name]
    section = obj.get_section(symbol["st_shndx"])
    if section.name.startswith(".data.rel.ro"):
        return location_va(obj, section, ro, robase, relro, slots)
    require(section.name.startswith(".rodata"), "unexpected read-only reference")
    size = symbol["st_size"] or section["sh_entsize"] or section["sh_size"]
    start = symbol["st_value"]
    value = section.data()[start:start+size]
    require(size in (16, 32, 192, 384) and len(value) == size, "unexpected constant width")
    # Small vectors may be pooled or embedded in larger curves' tables. Try
    # the first naturally aligned copy. Require uniqueness for full tables.
    off = ro.find(value)
    while off >= 0 and size <= 32 and (robase+off) % size:
        off = ro.find(value, off+1)
    require(off >= 0 and (size <= 32 or ro.find(value, off+1)<0), "constant placement")
    return robase+off, f"{size}-byte constant {digest(value)}"


def compare(deps):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "node #115 digest")
    node = ELFFile(BytesIO(image))
    text, rodata, relro = [node.get_section_by_name(s) for s in (".text", ".rodata", ".data.rel.ro")]
    ro, robase = rodata.data(), rodata["sh_addr"]
    slots = {r["r_offset"]:r["r_addend"] for r in node.get_section_by_name(".rela.dyn").iter_relocations()
             if r["r_info_type"] == 8}
    imports = import_slots(node, slots, text)
    _, frames = eh_frame_records(image)
    by_length = defaultdict(list)
    for frame in frames:
        by_length[frame["end"]-frame["start"]].append(frame["start"])
    sources, symbols = load_objects(deps)
    rows = {}
    for path, prefix in ((WAVE, "node115-w2-thinlto-"), (FORKS, "node115-zforks-w2-vendored-crates-")):
        for row in json.loads((PACKET.parent / path).read_bytes())["records"]:
            if row["start"] in STARTS:
                require(row["start"] not in rows, "duplicate source")
                rows[row["start"]] = (prefix, row)
    output = bytearray()
    records = []
    for va in STARTS:
        prefix, row = rows[va]
        obj, sym = sources[row["source_body_sha256"]][0]
        raw = obj.get_section(sym["st_shndx"]).data()
        require(va in by_length[len(raw)] and va+len(raw)==row["end"], "FDE extent")
        linked, alternate = bytearray(raw), bytearray(raw)
        fields = []
        for off, kind, addend, ref in source_fields(obj, sym):
            require(raw[off:off+4] == bytes(4), "unlinked field")
            label = ref.name
            hits = []
            if kind == 4:
                if isinstance(ref["st_shndx"], int):
                    source, callee = obj, ref
                    if not ref.name:
                        name = obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                        callee, = [s for s in obj.get_section_by_name(".symtab").iter_symbols() if s.name==name]
                    label = callee.name
                else:
                    source, callee = symbols[label]
                address, hits = function_va(source, callee, va, text, by_length)
            elif kind == 9:
                address = imports[label]
            else:
                require(kind == 2, "unexpected relocation type")
                address, label = literal_va(obj, ref, symbols, ro, robase, relro, slots)
            displacement = address + addend - (va+off)
            struct.pack_into("<i", linked, off, displacement)
            # Where another complete callee exists, prefer it as a stronger control.
            other = next((x for x in hits if x != address), address+16)
            struct.pack_into("<i", alternate, off, other + addend - (va+off))
            fields.append(dict(offset=off,kind=kind,addend=addend,name=label,destination=address,
                               callee_candidates=hits,control_destination=other))
        native = read(text, va, len(raw))
        require(digest(native) == row["target_body_sha256"], "prior target mismatch")
        require(native == linked, f"linked mismatch {va:#x}")
        require(native != alternate, "control matched")
        records.append(dict(id=prefix+f"{va:x}", symbol=sym.name, member=obj.filename,
                            start=va, end=row["end"], offset=len(output), sha256=digest(linked),
                            unlinked_sha256=digest(raw), before_raw_equal_bytes=sum(a==b for a,b in zip(raw,native)),
                            control_mismatches=sum(a!=b for a,b in zip(alternate,native)), fields=fields))
        output.extend(linked)
    report = dict(target_sha256=TARGET, lock_sha256=digest((PACKET.parent/LOCK).read_bytes()),
                  imports=imports,records=records)
    return {"linked-code.bin":bytes(output), "linked-comparison.json":(json.dumps(report,indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("deps",type=Path)
    parser.add_argument("--output-dir",type=Path)
    args = parser.parse_args()
    for name, data in compare(args.deps).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes()==data, "replay drift "+name)
        print(f"{digest(data)}  {name}")
