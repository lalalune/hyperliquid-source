"""Test a .tbss layout hypothesis against #115 instructions and prior native links."""
from collections import defaultdict
import json
import mmap
from pathlib import Path
import struct
import sys
from replay import HERE, SHA, TARGET, ELFFile, digest, dump, eh_frame_records, reference, require

ROCKS = Path("research/work-items/RE-002-node115-rocksdb-snappy-text-tail")
# Order is a hypothesis selected with the help of the accessors. No positions
# or sizes are provided here. Choose one instruction for each proposed slot.
RUST = [
    ("THREAD_HEAD", 0x474fb00, 0x474fb09),
    ("DEPTH", 0x150bfd0, 0x150bfd9),
    ("FLAG", 0x150bff0, 0x150bff9),
    ("TZ_INFO", 0x162aed0, 0x162aee4),
    ("6HANDLE", 0x2d0eef0, 0x2d0ef06),
    ("PER_HASHER_NONDETERMINISM", 0x26e6df0, 0x26e76dd),
    ("CACHED", 0x2e6def0, 0x2e6def9),
    ("3TID", 0x4738140, 0x4738149),
    ("3MDC", 0x47381a0, 0x47381a0),
    ("THREAD_DATA", 0x5bb1a60, 0x5bb1a8c),
    ("THREAD_RNG_KEY", 0x2cad810, 0x2cad836),
    ("LOCK_LATCH", 0x5cc3e50, 0x5cc3e67),
    ("WORKER_THREAD_STATE", 0x5bbc310, 0x5bbc9af),
    ("OUTPUT_CAPTURE", 0x5c9b500, 0x5c9b56a),
    ("SPAWN_HOOKS", 0x5c9ee90, 0x5c9eea8),
    ("LOCAL_PANIC_COUNT", 0x5c9b059, 0x5c9b075),
    ("4KEYS", 0x1879450, 0x1879450),
    ("7CONTEXT", 0x160ead0, 0x160eaf6),
    ("7CURRENT", 0x5c82fd0, 0x5c82fdd),
    ("2id2ID", 0x5c82fd0, 0x5c83005),
    ("CURRENT_PARKER", 0x5cfd6a0, 0x5cfd6b7),
]


def native(raw, frames, bias):
    blob = (ROCKS/"linked-comparison.json").read_bytes()
    image = (ROCKS/"linked-code.bin").read_bytes()
    require(digest(blob) == "e5512774f5390273db6446ec9878f51a1933de71363f69be712caece5bbfbd83", "native report")
    report = json.loads(blob)
    require(report["target_sha256"] == SHA and digest(image) == report["code_sha256"], "native image")
    refs = defaultdict(list)
    for r in report["records"]:
        a, end = r["start"], r["end"]
        o = r["offset"]
        body = raw[a-bias:end-bias]
        for off, kind, key, tp, add in r["builds"][0]["fields"]:
            if kind not in (19, 21) or tp >= 0 or tp == -4272:
                continue
            require(frames[a] == end and body == image[o:o+len(body)] and digest(body) == r["sha256"],
                    "native FDE changed")
            # GNU TLSGD pair -> two local-exec instructions. DTPOFF32 -> TPOFF32.
            if kind == 19:
                require(body[off-4:off+8].hex() == "64488b042500000000488d80" and add == -4, "GD to LE")
                at, adjustment = off+8, 0
            else:
                at, adjustment = off, add
            require(struct.unpack_from("<i", body, at)[0] == tp + adjustment, "native TP displacement")
            refs[(key,tp)].append((a,at,kind,add,body[at:at+4].hex()))
    rows = []
    for s in report["tls"]["sections"]:
        if not s["section"].startswith(".tbss."):
            continue
        name = s["section"][6:]
        uses = refs.pop((name,s["chosen"]))
        a, at, kind, add, field = uses[0]
        rows.append(dict(symbol=name, member=s["unit"], size=s["size"], align=s["alignment"],
                         witness=dict(fde_start=hex(a), field_va=hex(a+at), source_kind=kind, addend=add,
                                      raw_field=field, tpoff=s["chosen"], fields_verified=len(uses))))
    require(len(rows) == 11 and not refs, "native symbol mapping")
    return rows


def pack(rows, extent):
    out = []
    cursor = 0
    for r in rows:
        alignment = r["align"]
        require(alignment > 0 and not alignment & (alignment-1), "alignment")
        pos = (cursor+alignment-1) & -alignment
        require(pos-extent == r["witness"]["tpoff"], "placement "+r["symbol"])
        out.append(dict(tbss_offset=pos, pad_before=pos-cursor, **r))
        cursor = pos+r["size"]
    require(cursor == extent, "tail")
    return out


def audit(raw):
    require(digest(raw) == SHA, "target")
    node = ELFFile(raw)
    tls, = (s for s in node.iter_segments() if s["p_type"] == "PT_TLS")
    tb = node.get_section_by_name(".tbss")
    text = node.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    require(tls["p_vaddr"] + tls["p_filesz"] == tb["sh_addr"] and tls["p_memsz"] % 16 == 0
            and tls["p_align"] == tb["sh_addralign"] == 16 and tb["sh_type"] == "SHT_NOBITS"
            and tb["sh_size"] == tls["p_memsz"]-tls["p_filesz"] == 1632 and tb["sh_flags"] == 0x403, "bounds")
    frames = {r["start"]:r["end"] for r in eh_frame_records(raw)[1]}
    candidates = json.loads((HERE/"tbss-inputs.json").read_bytes())
    rows = []
    for key, start, va in RUST:
        record, = [r for r in candidates if key in r["symbol"]]
        candidates.remove(record)
        rows.append(dict(**record, witness=reference(raw, text, frames, start, va)))
    require(not candidates, "unplaced object")
    rows.extend(native(raw, frames, bias))
    result = pack(rows, tb["sh_size"])
    for i, r in enumerate(rows):
        altered = dict(r, witness=dict(r["witness"], tpoff=r["witness"]["tpoff"]+1))
        try:
            pack(rows[:i]+[altered]+rows[i+1:], tb["sh_size"])
        except ValueError:
            continue
        raise ValueError("accepted a shifted TLS witness")
    # LocalKey pointers link generic accessors to more specific calling code.
    slots = {(va, add) for va, info, add in struct.iter_unpack("<QQq", node.get_section_by_name(".rela.dyn").data())
             if info == 8 and add in (0x162aed0, 0x4738140, 0x47381a0)}
    keys = []
    for site, slot, accessor in [(0x16297bd,0x6405998,0x162aed0), (0x4738819,0x64945f8,0x4738140),
                                 (0x473877e,0x6494600,0x47381a0)]:
        lea = raw[site-bias:site-bias+7]
        require(lea[:3] in (b"\x48\x8d\x35",b"\x48\x8d\x3d")
                and site+7+struct.unpack_from("<i",lea,3)[0] == slot and (slot,accessor) in slots, "LocalKey xref")
        keys.append(dict(site=hex(site), raw=lea.hex(), slot=hex(slot), relative_addend=hex(accessor)))
    count = sum(r["witness"].get("fields_verified", 0) for r in result)
    return dict(target=SHA, section=".tbss", file_bytes=0, memory_bytes=tb["sh_size"],
                symbol_bytes=sum(r["size"] for r in result), alignment_bytes=sum(r["pad_before"] for r in result),
                rust_operand_witnesses=len(RUST), native_fields_verified=count,
                rejected_shifts=len(rows), local_key_refs=keys, placement_hypothesis=result)


if __name__ == "__main__":
    with open(TARGET, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        report = audit(raw)
    path = HERE/"tbss.json"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(dump(report))
    require(path.read_bytes() == dump(report), "saved .tbss changed")
    print(HERE.name, SHA, ".tbss")
    print({k:v for k,v in report.items() if isinstance(v,int)})
