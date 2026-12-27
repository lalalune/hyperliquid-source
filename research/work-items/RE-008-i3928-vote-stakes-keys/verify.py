"""Static #115 L1VoteStakes key extraction, RE-008 #3928."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import sys

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc

ITEMS = ROOT / "research/work-items"
READER = ITEMS / "RE-002-node115-serde-l1-vote-stakes"
SOURCE = ITEMS / "RE-008-alt-state-type-decoders/harness/state/l/src/votes.rs"
START, END = 0x1f9ad20, 0x1f9ba38


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(raw):
    return sha256(raw).hexdigest()


def names(source):
    body, = re.findall(rb"pub struct L1VoteStakes\s*\{([^{}]+)\}", source)
    keys = re.findall(rb"\bpub\s+(\w+)\s*:", body)
    need(len(keys) == len(set(keys)) == 2 and all(len(key) == 3 for key in keys), "two distinct keys")
    return keys


def extract(path):
    """Follow relocations from the actual decoder, not a search for the strings."""
    obj = uc.Object(path.read_bytes())
    symbol, = [(sec, offset, size) for labels, sec, offset, size in obj.functions()
               if any(all(tag in name for tag in ("7StrRead", "18deserialize_struct", "12L1VoteStakes"))
                      for name in labels)]
    sec, offset, size = symbol
    need(offset == 0 and size == END-START and obj.section(sec) == (READER/"bodies.bin").read_bytes(),
         "complete candidate")
    rows = json.loads((READER / "records.json").read_bytes())["relocations"]
    rels = obj.relocations(sec)
    need(len(rels) == len(rows) == 79, "relocation count")
    need(all(type(r["offset"]) is int and type(r["kind"]) is int
             and type(r["addend"]) is int for r in rows)
         and {r["offset"] for r in rows} == set(rels), "relocation census")
    keys = names(SOURCE.read_bytes())
    by_key, targets = {}, {}
    for rec in rows:
        pos = rec["offset"]
        kind, index, add = rels[pos]
        need((kind, add) == (rec["kind"], -4) and rec["addend"] == -4, "reader field")
        if kind != 2:
            continue
        _, _, section, value, _ = obj.syms[index]
        raw = obj.section(section)
        if raw not in keys:
            continue
        label = obj.section_name(section)
        need(value == 0 and label.startswith(".rodata.") and not obj.relocations(section), "whole literal")
        need(targets.setdefault(raw, section) == section, "duplicate object")
        by_key.setdefault(raw, dict(section=label, fields=[]))["fields"].append(pos)
    need(set(by_key) == set(keys), "decoder keys")
    return b"".join(obj.section(targets[key]) for key in keys), [by_key[key] for key in keys]


def compare(image, blob, objects):
    keys = names(SOURCE.read_bytes())
    need(len(blob) == 6 and blob == b"".join(keys), "compiled names")
    record = json.loads((READER / "records.json").read_bytes())
    raw = (READER / "bodies.bin").read_bytes()
    node = image.body(START, END-START)
    need(record["target"] == uc.SHA256 and image.fdes[START]["end"] == END
         and digest(node) == record["target_body_sha256"] and digest(raw) == record["source_sha256"]
         and len(raw) == len(node), "reader identity")
    need(all(type(r[k]) is int for r in record["placements"] for k in ("offset", "address"))
         and all(type(r[k]) is int for r in record["relocations"]
                 for k in ("offset", "kind", "addend", "width")), "field types")
    placements = {r["offset"]: r["address"] for r in record["placements"]}
    slots = {r["offset"]: (r["kind"], r["addend"], r["width"]) for r in record["relocations"]}
    need(len(placements) == len(slots) == 79 and placements.keys() == slots.keys(), "field census")
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    decoder.detail = True
    instructions = list(decoder.disasm(node, START))
    need(sum(i.size for i in instructions) == len(node), "decoder span")
    leas = {i.address+i.disp_offset-START: i for i in instructions
            if i.mnemonic == "lea" and i.disp_size == 4 and i.operands[1].mem.base == capstone.x86.X86_REG_RIP}
    labels = {obj["section"] for obj in objects}
    need(len(labels) == 2 and all(re.fullmatch(r"\.rodata\.l1v\.\d+", x) for x in labels), "object sections")
    seen, records = set(), []
    for i, (key, obj) in enumerate(zip(keys, objects, strict=True)):
        fields = obj["fields"]
        need(len(fields) == 2 and fields == sorted(set(fields)) and seen.isdisjoint(fields), "two references")
        seen.update(fields)
        addresses, users = set(), []
        for pos in fields:
            need(pos in leas and slots.get(pos) == (2, -4, 4) and raw[pos:pos+4] == bytes(4), "PC32 field")
            insn = leas[pos]
            dst = insn.address + insn.size + insn.disp
            need(dst == placements[pos] == START+pos+4+struct.unpack_from("<i", node, pos)[0], "destination")
            addresses.add(dst)
            users.append(insn.address)
        need(len(addresses) == 1, "divergent references")
        addr, = addresses
        need({p for p, x in placements.items() if x == addr} == set(fields), "all references")
        start = image._offset(".rodata", addr)
        need(image.data[start:start+3] == key, "literal bytes")
        records.append(dict(address=addr, size=3, offset=i*3, sha256=digest(key),
                            input_section=obj["section"], fields=fields, instructions=users))
    need(records[0]["address"] + 3 == records[1]["address"], "adjacent keys")
    return dict(target_sha256=uc.SHA256, source=str(SOURCE.relative_to(ROOT)),
                reader=START, data_sha256=digest(blob), records=records)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--object", type=Path, help="candidate.o produced by the matched reader build")
    args = parser.parse_args()
    blob = (HERE / "data.bin").read_bytes()
    saved = json.loads((HERE / "records.json").read_bytes())
    objects = [dict(section=r["input_section"], fields=r["fields"]) for r in saved["records"]]
    if args.object:
        need(extract(args.object) == (blob, objects), "compiler object differs")
    need(compare(uc.load_target(), blob, objects) == saved, "report")
    print("L1VoteStakes: two complete 3-byte objects, four reader references, six bytes equal")


if __name__ == "__main__":
    main()
