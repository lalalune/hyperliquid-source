"""Check the extended caller in two post-ThinLTO objects and their linked images."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import verify as compact
from verify import ROOT, SHA, compare, require, sha, sections, fde_extents

START = 0x5ab80d0
END = 0x5ab823b
SINGLE = "_ZN12node115_fees11volume_fold19accumulate_extended17h"
BATCH = "_ZN20node115_fee_segments14batch_extended17h"
SUM = "_ZN20node115_fee_segments12sum_extended17h"
HELPERS = {
    SINGLE: (0x56195a0, 663, "bf74ef6f029c0d2986a6d0adddbf86c4a3401e21a906fb62d0fa0f5d79bf450a"),
    BATCH: (0x543dc50, 1188, "f9aca4c8902f74d8b2c647412916a7881e2281eb97c740c62dab4b6847cfd955"),
}
CALLS = [(84, SINGLE), (221, SINGLE), (261, BATCH), (335, SINGLE)]


def destination(body, va, field):
    require(body[field-1] == 0xe8, "expected direct call")
    return va + field + 4 + struct.unpack_from("<i", body, field)[0]


def symbols(elf, prefix):
    return [s for s in elf.get_section_by_name(".symtab").iter_symbols()
            if s["st_info"]["type"] == "STT_FUNC" and s.name.startswith(prefix)]


def extract(out):
    hits = []
    for path in (out / "release/deps").glob("node115_fee_segments-*.node115_fee_segments-*.rcgu.o.rcgu.o"):
        with path.open("rb") as file:
            elf = ELFFile(file)
            require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")
            for sym in symbols(elf, SUM):
                section = elf.get_section(sym["st_shndx"])
                require(sym["st_value"] == 0 and sym["st_size"] == section.data_size == END-START, "extent")
                rel, = [r for r in elf.iter_sections() if r["sh_type"] == "SHT_RELA"
                        and r["sh_info"] == sym["st_shndx"]]
                table = elf.get_section(rel["sh_link"])
                rows = [dict(offset=r["r_offset"], kind=r["r_info_type"], addend=r["r_addend"],
                             width=4, symbol=table.get_symbol(r["r_info_sym"]).name)
                        for r in rel.iter_relocations()]
                hits.append((sym.name, section.data(), rows))
    hit, = hits
    return hit


def validate(obj, rows, target, va, addresses):
    require(len(obj) == len(target) == END-START and len(rows) == 4, "extent or relocations")
    result = compare(obj, target, rows)
    require(result["relocation_qualified"], "instruction drift")
    for (off, prefix), row in zip(CALLS, rows):
        require((row["offset"], row["kind"], row["addend"], row["width"]) == (off, 4, -4, 4)
                and obj[off-1:off+4] == b"\xe8\0\0\0\0", "PLT32")
        require(row["symbol"].startswith(prefix), "helper layout")
        require(destination(target, va, off) == addresses[prefix], "wrong call target")
    return result


def replay(out):
    # Record compact replay separately, including any symbol drift.
    prior = json.loads((HERE.parent / "records.json").read_text(encoding="utf-8"))["records"][0]
    old_obj = bytes.fromhex((HERE.parent / "source.hex").read_text(encoding="utf-8"))
    current, relocations = compact.extract(out)
    require(old_obj == current, "compact body drift")
    compact_check = dict(exact=prior["relocations"] == relocations,
                         recorded=prior["relocations"], observed=relocations)
    name, obj, rows = extract(out)
    with (out / "release/node115-fee-segments").open("rb") as f:
        elf = ELFFile(f)
        linked = {}
        for prefix in [SUM, SINGLE, BATCH]:
            sym, = symbols(elf, prefix)
            linked[prefix] = dict(name=sym.name, va=sym["st_value"], size=sym["st_size"])
            if prefix == SUM:
                sec = elf.get_section(sym["st_shndx"])
                pos = sym["st_value"] - sec["sh_addr"]
                body = sec.data()[pos:pos+sym["st_size"]]
        require(name == linked[SUM]["name"] and all(row["symbol"] == linked[p]["name"]
                for row, (_, p) in zip(rows, CALLS)), "linked names")
        validate(obj, rows, body, linked[SUM]["va"], {p: s["va"] for p, s in linked.items()})
    return obj, rows, linked, body, compact_check


def main():
    out = Path(sys.argv[1])
    obj, rows, linked, body, compact_check = replay(out / "a")
    require((obj, rows, linked, body, compact_check) == replay(out / "b"), "build drift")
    baseline, original_rows = compact.extract(out / "original")
    require(baseline == obj and original_rows == compact_check["observed"],
            "extended harness changed compact code or relocation records")
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == SHA, "node digest")
    text, = [s for s in sections(image) if s["name"] == ".text"]
    _, frames, _ = fde_extents(image)
    index = {s["start"]: s for s in frames if s["section"] == ".text"}

    def read(va, size):
        i = va - text["address"] + text["offset"]
        return image[i:i+size]

    require(index[START]["end"] == END, "caller FDE")
    for va, size, digest in HELPERS.values():
        require(index[va]["end"] == va+size and sha(read(va, size)) == digest, "helper FDE")
    incoming = {}
    for pc in (0x5343898, 0x55cfb9d, 0x560c33b, 0x560e478):
        code = read(pc, 5)
        require(destination(code, pc, 1) == START, "incoming call")
        incoming[hex(pc)] = code.hex()
    target = read(START, END-START)
    addresses = {p: h[0] for p, h in HELPERS.items()}
    result = validate(obj, rows, target, START, addresses)
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        try:
            validate(obj, rows, bad, START, addresses)
        except ValueError:
            continue
        raise ValueError(f"accepted change at {i}")
    twin = read(compact.START, len(obj))
    compact.validate(baseline, twin, original_rows)
    require(compare(obj, twin, rows)["relocation_qualified"], "expected masked twin")
    try:
        validate(obj, rows, twin, compact.START, addresses)
    except ValueError as e:
        require(str(e) == "wrong call target", "unexpected twin rejection")
    else:
        raise ValueError("compact twin accepted")
    record = dict(node_sha256=SHA, start=START, end=END, fde=index[START]["fde"], incoming=incoming,
                  helpers=HELPERS, object_hex=obj.hex(), target_hex=target.hex(), linked_hex=body.hex(),
                  compact_check=compact_check, linked=linked, relocations=rows, comparison=result, mutations_rejected=len(target))
    print(json.dumps(record, indent=2), flush=True)



if __name__ == "__main__":
    main()
