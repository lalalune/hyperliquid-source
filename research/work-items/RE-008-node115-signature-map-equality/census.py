"""RE-008 #3926. Compare the certificate iterator equality and its map caller."""
from pathlib import Path
import io
import json
import struct
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
WINDOW_PREFIX = "node115-re008-signature-map-equality-"
EQ, MAP = 0x4e550e0, 0x4e08870


def build_delta(records, bodies_sha, census_sha):
    base = HERE.relative_to(ROOT).as_posix()
    path, report = base+"/bodies.bin", base+"/census.json"
    rec = records[0]
    if (rec["start"], rec["end"], rec["source_offset"]) != (EQ, EQ+1843, 0):
        raise ValueError("equality extent")
    window = dict(
        id=WINDOW_PREFIX+"4e550e0", component="consensus", dependency="rust-core", target="node115",
        label="Iterator::eq_by over certificate address and signature entries (0x4e550e0)",
        start=EQ, end=rec["end"], target_body_sha256=rec["target_body_sha256"],
        source=dict(path=path, encoding="binary", offset=0, length=1843, body_sha256=rec["source_body_sha256"]),
        source_kind="Rust 1.95.0 core specialization with batch 14 signature map",
        boundary_basis="Whole node #115 .text FDE and STT_FUNC called by certificate map equality",
        evidence=report, relocations=dict(path=report, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={path: bodies_sha, report: census_sha})


if __name__ == "__main__":
    sys.path.insert(0, str(HERE.parent / "RE-008-node115-validator-weight-folds"))
    from census import (check, sha, u32, relocs, location, destination, byte_progress, fde_extents,
                        SHA, LOC, ASCEND, DESCEND, FAIL)


def extract(folder, mode):
    defs, symbols = {}, {}
    for file in sorted((folder/mode).glob("consensus_types.consensus_types.*.o")):
        obj = ELFFile(io.BytesIO(file.read_bytes()))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if not sym["st_size"]:
                continue
            name = sym.name
            sec = obj.get_section(sym["st_shndx"])
            symbols[name] = obj, sec, sym["st_value"]
            if "Iterator5eq_by17h" in name:
                a = EQ
            elif "L1Map" in name and "PartialEq$GT$2eq17h" in name:
                a = MAP
            else:
                continue
            check(a not in defs and sec.name == ".text."+name and not sym["st_value"]
                  and sym["st_info"]["type"] == "STT_FUNC" and sec["sh_size"] == sym["st_size"], name)
            defs[a] = (name, obj, sec)
    out = {}
    for a in (EQ, MAP):
        name, obj, sec = defs[a]
        fields = []
        for r, _, n in relocs(obj, sec):
            off = r["r_offset"]
            kind = r["r_info_type"]
            check(r["r_addend"] == -4 and u32(sec.data(), off) == 0, n)
            fields.append(dict(offset=off, type=kind, width=4, addend=-4, symbol=n))
        if a == MAP:
            call, = fields
            check(call["offset"] == 0x19c and call["type"] == 4 and
                  call["symbol"].removeprefix(".text.") == defs[EQ][0], call)
        if mode != "direct":
            out[a] = (sec.data(), fields)
            continue
        endpoints = {0x19c: EQ} if a == MAP else {
            0x6f6: ASCEND, 0x6fc: FAIL, 0x705: ASCEND, 0x70b: FAIL,
            0x714: DESCEND, 0x71a: FAIL, 0x721: ASCEND, 0x727: FAIL}
        check([r["offset"] for r in fields] == list(endpoints), name)
        for r in fields:
            dst = endpoints[r["offset"]]
            r["endpoint"] = hex(dst)
            if dst in LOC:
                check(r["type"] == 2, r)
                location(symbols, r["symbol"], dst)
            if dst == FAIL:
                check(r["type"] == 9 and "unwrap_failed" in r["symbol"], r)
        section = obj.get_section_by_name(".eh_frame")
        pc, = [r["r_offset"] for r, _, n in relocs(obj, section)
               if n.removeprefix(".text.") == name and r["r_info_type"] == 2 and not r["r_addend"]]
        frames = section.data()
        cie = pc-4-u32(frames, pc-4)
        lsda = obj.get_section_by_name(".gcc_except_table."+name)
        out[a] = (name, sec.data(), fields, frames[cie:cie+4+u32(frames, cie)],
                  frames[pc-8:pc-4+u32(frames, pc-8)], lsda.data() if lsda else b"")
    return out


def run(folder, write):
    data = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == SHA, "target")
    elf = ELFFile(io.BytesIO(data))

    def read(a, size):
        off, = elf.address_offsets(a, size)
        return data[off:off+size]

    print("RE-008 #3926 Linux x86-64 node #115", SHA)
    index = {r["start"]: r for r in fde_extents.eh_frame_records(data)[1]}
    text = elf.get_section_by_name(".text")
    site = read(0x595fe70, 5)
    check(index[0x595fd20]["end"] == 0x596000d and site[0] == 0xe8 and
          destination(site, 0x595fe70, 1) == MAP, "nested decision")
    print("0x595fd20..0x596000d 0x595fe70", site.hex(), "->", hex(MAP))
    slots = {a: (t, v) for a, t, v in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if a in (ASCEND, DESCEND, FAIL)}
    check(slots[FAIL] == (8, 0x1680c10) and 0x1680c10 in index, "failure slot")
    print(hex(FAIL), "RELATIVE 0x1680c10")
    for a in (ASCEND, DESCEND):
        path, line, col = LOC[a]
        typ, ptr = slots[a]
        check(typ == 8 and read(ptr, len(path)) == path and
              read(a+8, 16) == struct.pack("<QII", len(path), line, col), "location")
        print(hex(a), hex(ptr), path.decode(), line, col)

    for mode in ("outlined", "two", "direct"):
        models = extract(folder/"first", mode)
        check(models == extract(folder/"second", mode), "rebuild "+mode)
        if mode == "direct":
            break
        parent, masks = models[MAP]
        check(len(parent) == 425 and byte_progress.compare(parent, read(MAP, 425), masks)["relocation_qualified"],
              "parent control")
        neg, fields = models[EQ]
        print(mode, "caller matches, eq_by", len(neg), sha(neg), "relocations", len(fields))
        if mode == "outlined":
            check(len(neg) == 649, "batch 14 control")
        else:
            stats = byte_progress.compare(neg, read(EQ, 1843), fields)
            diff = stats["non_relocation_difference_offsets"]
            print("two-unit unmasked differences", len(diff), "first", hex(diff[0]))
            check(len(diff) == 557 and not stats["relocation_qualified"], "same-size control")

    records, bodies = [], bytearray()
    for a, size in ((EQ, 1843), (MAP, 425)):
        name, body, fields, cie, frame, lsda = models[a]
        fde = index[a]
        check(text["sh_addr"] <= a < fde["end"] == a+size <= text["sh_addr"]+text["sh_size"]
              and len(body) == size, "bounds")
        target = read(a, size)
        stats = byte_progress.compare(body, target, fields)
        check(stats["relocation_qualified"], stats)
        print(hex(a), hex(a+size), name, sha(body), sha(target), stats)
        placed = bytearray(body)
        for r in fields:
            off, end = r["offset"], int(r["endpoint"], 16)
            check(destination(target, a, off) == end, "endpoint")
            struct.pack_into("<i", placed, off, end+r["addend"]-a-off)
            print(hex(a+off), r["type"], r["symbol"], hex(end))
        check(placed == target, "placement")
        tc = read(fde["cie"], len(cie))
        tf = read(fde["fde"], 4+u32(read(fde["fde"], 4), 0))
        k = 21 if lsda else 17
        check((tc == cie if not lsda else tc[:19]+tc[23:] == cie[:19]+cie[23:]) and
              frame[12:17] == tf[12:17] and frame[k:].rstrip(b"\0") == tf[k:].rstrip(b"\0") and
              bool(lsda) == bool(fde["lsda"]) and (not lsda or read(fde["lsda"], len(lsda)) == lsda), "CFI")
        print("placed", sha(placed), "FDE", hex(fde["fde"]), "CFI", frame[k:].hex(), "LSDA", lsda.hex() or "-")
        for i in range(size):
            bad = bytearray(target)
            bad[i] ^= 1
            check(not byte_progress.compare(body, bad, fields)["relocation_qualified"] or
                  any(destination(bad, a, r["offset"]) != int(r["endpoint"], 16) for r in fields), i)
        for bad in (target[:-1], target+b"\0"):
            try:
                byte_progress.compare(body, bad, fields)
            except ValueError:
                continue
            raise ValueError("accepted bad extent")
        records.append(dict(start=a, end=a+size, fde=fde, symbol=name, source_offset=len(bodies),
                            source_body_sha256=sha(body), target_body_sha256=sha(target),
                            comparison=stats, relocations=fields))
        bodies.extend(body)
    doc = dict(target="node115", sha256=SHA, records=records)
    for filename, raw in [("census.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", bodies)]:
        if write:
            (HERE/filename).write_bytes(raw)
        check((HERE/filename).read_bytes() == raw, filename)
    print("PASS equality pair, two builds, two variants, 2268 low-bit mutations")


if __name__ == "__main__":
    run(Path(sys.argv[1]), sys.argv[2:] == ["--write"])
