#!/usr/bin/env python3
"""RE-005 #3907. Reconcile the node #115 codec frames and full exception specifications."""
import argparse
from collections import Counter
import json
from pathlib import Path
import struct
import sys

import capstone

sys.path.insert(0, str(Path(__file__).resolve().parent))
import owners  # noqa: E402
import scope_rows  # noqa: E402
from owners import HERE, ROOT, elf, require  # noqa: E402
from byte_progress import compare, digest  # noqa: E402

TWINS = {0x4F2F630: 0x2AA0EC0, 0x2A95010: 0x22FAA70}
SLOT = 0x64EFA28


def index(image):
    """Decode the signed offsets in .eh_frame_hdr independently of the FDE parser."""
    h = image.secs[".eh_frame_hdr"]
    start = h["address"]
    buf = image.data[h["offset"]:h["offset"] + h["size"]]
    tags, delta, count = struct.unpack_from("<4siI", buf)
    require(tags == b"\x01\x1b\x03\x3b" and start + 4 + delta == image.secs[".eh_frame"]["address"],
            "header encodings or .eh_frame address")
    require(len(buf) == 12 + count * 8, "header extent")
    table = {}
    previous = -1
    for pc, ptr in struct.iter_unpack("<ii", buf[12:]):
        require(start + pc > previous, "header order")
        previous = start + pc
        table[previous] = start + ptr
    return table


def from_archive(row):
    r = scope_rows.reference(row)
    if r is None:
        return None
    if "start" in r:
        va = int(row["start"], 16)
        require(int(str(r["start"]), 0) == TWINS.get(va, va), "prior binding")
    # The first packet stores the entire FDE tail, starting with the zero
    # augmentation length. The other formats store the program after it.
    program = bytes.fromhex(r["program"])
    personality = b"zPLR\x00" in bytes.fromhex(r["cie"])
    if row["prior"] == scope_rows.PACKETS[0]:
        require(not personality and program[:1] == b"\x00", "scalar FDE prefix")
        cfa = program
    else:
        cfa = (b"\x04" + bytes(4) if personality else b"\x00") + program
    return dict(size=r["fde_range"], cie=r["cie"], cfa=cfa.hex(), section=r.get("lsda") or "",
                personality="rust_eh_personality" if personality else None)


def parse_section(raw):
    if not raw:
        return None
    def no_type(*args):
        raise ValueError("unexpected typeinfo reference")
    result = elf.parse_lsda(raw, 0, len(raw), no_type)
    if len(result["raw"]) > len(raw):
        raise ValueError("LSDA raw overruns its section")
    rest = raw[len(result["raw"]):]
    require(len(rest) <= 3 and not any(rest), "nonzero or excessive LSDA padding")
    return result


def route_check(code, sites):
    """Validate half-open protected ranges and every nonzero landing pad."""
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    instructions = list(md.disasm(code, 0))
    starts = {i.address for i in instructions}
    require(sum(i.size for i in instructions) == len(code), "incomplete disassembly")
    end = 0
    for off, length, landing, action in sites:
        require(length and off >= end and off in starts and
                (off + length in starts or off + length == len(code)), "call-site extent")
        require((not landing or landing in starts) and (not action or landing), "landing pad")
        end = off + length


def compare_frame(expected, target):
    require(expected["size"] == target["range"], "FDE length")
    require(expected["cie"] == target["cie"].hex() and expected["personality"] == target["personality"],
            "CIE or personality")
    a, b = bytes.fromhex(expected["cfa"]), target["cfa"]
    if a != b:
        require(len(a) == len(b) + 4 and elf.trimmed(a) == b, "call-frame program")
    parsed = parse_section(bytes.fromhex(expected["section"]))
    require((parsed and parsed["raw"]) == target["lsda"], "full exception table")
    if parsed:
        require(parsed["sites"] == target["sites"] and parsed["filters"] == target["filters"],
                "call sites or filters")
    return "exact" if a == b else "four extra object no-ops"


def check_prefix(old, compiled):
    """A legacy prefix is evidence for the bytes present, not for any missing suffix."""
    stored = bytes.fromhex(old["section"])
    table = parse_section(bytes.fromhex(compiled["section"]))
    if not table:
        require(not stored, "unexpected old LSDA")
        return False
    raw = table["raw"]
    if stored.startswith(raw):
        require(len(stored)-len(raw) <= 3 and not any(stored[len(raw):]), "old padding")
        return False
    require(table["filters"] == {1: (-1,)} and raw == stored + b"\x00", "unexpected short table")
    # -1 refers to the first specification at the type-table base.
    delta, pos = elf.uleb(raw, 2, len(raw))
    require(pos + delta == len(stored), "not a terminal exception specification")
    return True


def text_binding(record, code):
    raw = bytes.fromhex(record["body"])
    require(len(raw) == len(code), "compiler extent")
    fields = []
    for pos, kind, add in record["fields"]:
        require(kind in (2, 4, 9) and add in (-4, -5) and raw[pos:pos+4] == bytes(4), "compiler field")
        fields.append(dict(offset=pos, type=kind, width=4, addend=add))
    stats = compare(raw, code, fields)
    require(stats["relocation_qualified"], "different code outside compiler fields")
    return stats


def inspect(image, scope, builds):
    lookup = index(image)
    require(set(builds) == {hex(a) for values in owners.JOBS.values() for a in values}, "build set")
    counts, rows = Counter(), []
    earlier = scope_rows.earlier()
    for a, row in sorted(scope.items()):
        t = image.frame(a)
        require(lookup.get(a) == t["fde"] and int(row["end"], 16) == a+t["range"], "FDE lookup")
        code = image.body(a, t["range"])
        require(digest(code) == row["target_sha256"], "reference text")
        if t["lsda"] is not None:
            require(image.cies[t["cie_va"]]["personality_slot"] == SLOT and
                    image.slots[SLOT] == "rust_eh_personality", "personality slot")
        old = from_archive(row)
        rebuilt = builds.get(hex(a))
        info = dict(start=hex(a), fde=hex(t["fde"]), size=t["range"], cie=hex(t["cie_va"]),
                    lsda_va=hex(t["lsda_va"]) if t["lsda"] else None)
        if rebuilt is not None:
            stats = text_binding(rebuilt, code)
            counts["fresh_raw_equal"] += stats["raw_equal_bytes"]
            counts["fresh_fixed_equal"] += stats["equal_non_relocation_bytes"]
            counts["fresh_text"] += len(code)
            counts["fresh_fields"] += len(rebuilt["fields"])
            info["recipe"] = rebuilt["recipe"]
            if old is not None:
                shorter = check_prefix(old, rebuilt)
                if shorter:
                    # Verify the remaining old fields against #115 with the
                    # independently rebuilt complete table. Do not pad a prefix.
                    counts["prior_prefixes"] += 1
                    info["prior_prefix_bytes"] = len(bytes.fromhex(old["section"]))
                    old = dict(old, section=rebuilt["section"])
                if compare_frame(old, t) != "exact":
                    require(scope_rows.reference(row).get("last_in_object"), "old object padding")
        require(rebuilt is not None or old is not None, "missing compiler evidence")
        status = compare_frame(rebuilt or old, t)
        if not rebuilt and status != "exact":
            require(scope_rows.reference(row).get("last_in_object"), "archive object padding")
        counts["object_padding"] += int(status != "exact")
        counts["previous_five"] += int(a in earlier)
        counts["functions"] += 1
        counts["text_bytes"] += len(code)
        counts["cfa_bytes"] += len(t["cfa"]) - 1 - t["cfa"][0]
        counts["fde_bytes"] += len(image._record_bytes(t["fde"]))
        counts["fresh"] += int(rebuilt is not None)
        info["cfa"] = status
        if t["lsda"] is not None:
            route_check(code, t["sites"])
            counts["lsdas"] += 1
            counts["lsda_bytes"] += len(t["lsda"])
            counts["sites"] += len(t["sites"])
            counts["protected"] += sum(bool(s[2]) for s in t["sites"])
            counts["negative_filters"] += int((-1,) in t["filters"].values())
            info.update(table_size=len(t["lsda"]), sites=t["sites"], filters=t["filters"])
        rows.append(info)
    require(len(earlier) == 202 and counts["previous_five"] == 190, "historical overlap")
    return dict(target=elf.SHA256, summary=dict(counts), rows=rows)


def encode(data):
    return (json.dumps(data, separators=(",", ":")) + "\n").encode()


def emit_frames(builds):
    return b"".join(encode(dict(start=va, **r)) for va, r in builds.items())


def load_frames():
    records = [json.loads(line) for line in (HERE / "compiler.jsonl").read_bytes().splitlines()]
    frames = {r.pop("start"): r for r in records}
    require(len(frames) == len(records), "duplicate compiler frame")
    return frames


def summary_tsv(doc):
    lines = ["start\tsize\tfde\tcie\tprogram\tlsda\tbytes\tsites\tpads\tfilter_minus_one\tprior_prefix_bytes"]
    for r in doc["rows"]:
        sites = r.get("sites", [])
        values = [r["start"], r["size"], r["fde"], r["cie"], r["cfa"], r["lsda_va"] or "-",
                  r.get("table_size", 0), len(sites), sum(bool(s[2]) for s in sites),
                  int((-1,) in r.get("filters", {}).values()), r.get("prior_prefix_bytes", "-")]
        lines.append("\t".join(map(str, values)))
    return ("\n".join(lines) + "\n").encode()


def sites_tsv(doc):
    lines = ["start\tfrom\tto_exclusive\tlanding_pad\taction\tfilters"]
    for r in doc["rows"]:
        a = int(r["start"], 16)
        for p, n, h, action in r.get("sites", []):
            filters = ",".join(map(str, r["filters"].get(action, ())))
            lines.append("\t".join([r["start"], hex(a+p), hex(a+p+n), hex(a+h) if h else "-",
                                     str(action), filters or "-"]))
    return ("\n".join(lines) + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--build", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if args.write and not args.build:
        parser.error("--write requires --build")
    image = elf.load_target()
    scope = scope_rows.inputs()
    frames = owners.rebuild(image) if args.build else load_frames()
    report = inspect(image, scope, frames)
    print("RE-005 #3907 Linux x86-64 node #115", elf.SHA256)
    for filename, raw in [("compiler.jsonl", emit_frames(frames)), ("frames.tsv", summary_tsv(report)),
                          ("call-sites.tsv", sites_tsv(report))]:
        path = HERE / filename
        if args.write:
            path.write_bytes(raw)
        require(path.read_bytes() == raw, filename + " differs")
        print(digest(raw), filename)
    print(report["summary"])


if __name__ == "__main__":
    main()
