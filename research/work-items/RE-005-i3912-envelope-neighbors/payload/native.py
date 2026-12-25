"""RE-005 #3912. Replay the complete envelope, table, calls and unwind metadata."""
import csv
import json
import struct
import sys

from compiler import (ARCHIVE, BASE, CARGO, CODE, EARLY, HERE, LENGTH, PREVIOUS, ROOT,
                      RUST, archive, reparse, require, sha, u32)
from verify import SHA, body, read, relative
from compare import resume
from byte_progress import compare
from elf_index import unwind_index
from foundation_lsda_call_site import decode_lsda
import action_wire_signing_digest_115 as model

START, END = 0x36c5720, 0x36c5a73
TABLE = 0x79b570
FDE, CIE, LSDA = 0x11efe28, 0x103d604, 0x2bafc0
ID = "node115-fp-action-wire-envelope-payload-36c5720"
CALLERS = ((0x38d91b0, 0x65), (0x3d37e80, 0x23))
FREE = ("_rjem_sdallocx", 0x64df4a0, 0x635de30)
RESUME = ("_Unwind_Resume", None, 0x63f0a50)
# Compiler displacement offset -> symbol identity, slot if indirect, destination VA.
CALLS = {
    84: ("_rjem_malloc", 0x64df480, 0x6355830),
    182: ("probe..action..Action$GT$9serialize17h", None, 0x36b1600),
    280: ("alloc..slice..Concat$LT$T$GT$$GT$6concat17h", None, 0x3d9e820),
    296: FREE, 317: FREE, 389: FREE, 418: FREE,
    550: ("multi", 0x64e8f88, 0x3d37e80),
    565: ("order", 0x64e8f90, 0x37b97a0),
    772: ("18handle_alloc_error", 0x64df490, 0x141e251),
    783: ("drop_in_place$LT$$u5b$alloc..vec..Vec$LT$u8$GT$$u3b$$u20$2$u5d$$GT$", None, 0x36cf290),
    791: RESUME, 823: FREE, 839: FREE, 847: RESUME,
}
ARMS = BASE / "arms.tsv"
REPORT = EARLY / "comparison.json"
PRIOR = EARLY / "compiled.bin"


def original(img):
    old = json.loads(REPORT.read_bytes())
    compact = old["compact"]
    baseline = PRIOR.read_bytes()[:compact["length"]]
    require(old["node115"] == SHA and int(old["target"], 16) == START and
            old["sha256"] == sha(body(img, START)) and old["size"] == LENGTH and
            len(baseline) == 814 and sha(baseline) == compact["code_sha256"], "prior 814-byte miss")
    helpers = {}
    for child in compact["children"]:
        at = int(child["start"], 16)
        data = body(img, at)
        require(len(data) == child["length"] and sha(data) == child["target_sha256"],
                "existing child FDE and hash")
        helpers[hex(at)] = sha(data)
    require(set(helpers) == {"0x36b1600", "0x3d9e820", "0x36cf290"}, "existing helper set")
    return dict(code_sha256=sha(baseline), length=len(baseline), matched=False,
                existing_children=helpers, named_config=old["named"]["config"])


def table(code, raw, record, previous):
    # In the source ET_REL each PC32 entry at +4*i names the text section.
    # Its distance from the text start is r_addend - 4*i, prior to any link.
    require(relative(START, code, 53) == TABLE and len(raw) == 92*4 and
            code[0x32:0x35] == bytes.fromhex("48 8d 05"), "table reference")
    values = [TABLE + delta - START for delta, in struct.iter_unpack("<i", raw)]
    emitted = [addend - 4*i for i, addend in enumerate(record["table_addends"])]
    require(emitted == values and all(0 <= p < LENGTH for p in emitted), "all 92 PC32 entries")
    require([START+p for p in values] == [int(s, 16) for s in previous["entries"]], "prior table VAs")
    arms = list(csv.DictReader(ARMS.read_text().splitlines(), delimiter="\t"))
    names, routes = [], []
    for i, (arm, off) in enumerate(zip(arms, values, strict=True)):
        require(int(arm["index"]) == i and (arm["tag"] == "niche" if i == 20
                else int(arm["tag"], 16) == 134+i), "serializer selector")
        names.append(arm["variant_ident"])
        expected = {14: 0x22c, 52: 0x21d, 17: 0x2ee}.get(i, 0x4d if i < 17 else 0x42)
        require(off == expected, "case entry")
        routes.append({0x22c: "order", 0x21d: "multi"}.get(off, "generic"))
    require(routes == previous["routes"] and names[14] == "Order" and names[52] == "MultiSig" and
            names[20] == "VoteGlobal", "authenticated routes")
    return dict(address=TABLE, native_sha256=sha(raw), entry_offsets=values,
                order_index=14, multi_index=52, borrow_index=20, fallback_count=routes.count("generic"))


def calls(img, code, refs):
    require([r["offset"] for r in refs] == list(CALLS), "15 call displacements")
    resolved = []
    for ref in refs:
        off = ref["offset"]
        token, slot, target = CALLS[off]
        label = ref["symbol"] or ref["section"]
        kind, op = (9, b"\xff\x15") if slot else (4, b"\xe8")
        require(ref["kind"] == kind and ref["addend"] == -4 and ref["width"] == 4 and
                (label == token if token in ("order", "multi", "_Unwind_Resume") or
                 token.startswith("_rjem") else token in label), "ELF symbol and instruction")
        require(code[off-len(op):off] == op and relative(START, code, off) == (slot or target),
                "decoded call target")
        if slot:
            require(img.relative()[slot] == target, "GOT destination")
        if token == "_Unwind_Resume":
            slot = resume(img)
            hi = None
        else:
            hi = img.exact_fde(target)[1]
        resolved.append(dict(offset=off, call_va=START+off-len(op), symbol=token, slot=slot,
                             destination=target, destination_end=hi))
    return resolved


def caller(code, start, off):
    require(code[off] == 0xe8 and relative(start, code, off+1) == START, "direct caller")
    return dict(start=start, end=start+len(code), body_sha256=sha(code), call=start+off, destination=START)


def frame(img):
    _, hdr = unwind_index(img.blob)
    require((START, FDE) in {(r["start"], r["fde"]) for r in hdr}, "FDE indexed")
    row, = [r for r in model.eh_frame_records(img.blob, img.sections)[1] if r["start"] == START]
    return row


def unwind(img, row, record):
    require((row["start"], row["end"], row["fde"], row["cie"], row["lsda"]) ==
            (START, END, FDE, CIE, LSDA), "native frame ownership")
    fde, cie = read(img, FDE, 76), read(img, CIE, 32)
    a, c = bytes.fromhex(record["unwind"]["fde"]), bytes.fromhex(record["unwind"]["cie"])
    require(FDE+4-u32(fde, 4) == CIE and relative(FDE-4, fde, 8) == START and
            relative(FDE-4, fde, 17) == LSDA and u32(fde, 12) == LENGTH and
            fde[:4] == a[:4] and fde[12:17] == a[12:17] and fde[21:] == a[21:], "FDE and all CFI")
    slot = relative(CIE-4, cie, 19)
    require(cie[:19] == c[:19] and cie[23:] == c[23:] and slot == 0x64efa28 and
            img.relative()[slot] == 0x5cad7b0 and 0x5cad7b0 in img.fde_ends, "CIE personality")
    table_bytes = read(img, LSDA, 24)
    require(table_bytes == bytes.fromhex(record["source_lsda"]), "complete LSDA")
    sites = decode_lsda(table_bytes, LSDA, LSDA)["call_sites"]
    require([(s["start_offset"], s["byte_length"], s["landing_pad"], s["action"]) for s in sites]
            == [(0xa5, 21, "0x31b", 0), (0x107, 21, "0x308", 0), (0x11c, 567, "0x0", 0)],
            "serializer and concatenation cleanup")
    return dict(**row, encoded_fde=fde.hex(), encoded_cie=cie.hex(), personality_slot=slot,
                native_lsda=table_bytes.hex(), call_sites=sites)


def verify(img, indexed, raw):
    row = reparse(raw)
    data = body(img, START)
    off = row["source_offset"]
    source = raw[off:off+LENGTH]
    refs = row["relocations"]
    result = compare(source, data, refs)
    require(len(data) == LENGTH == END-START and result["relocation_qualified"] and
            result["raw_equal_bytes"] == 790 and result["equal_non_relocation_bytes"] == 787,
            "fixed bytes")
    require(data[0x98:0xa0] == bytes.fromhex("c744247800040000"), "compact encoding")
    return dict(**row, id=ID, start=START, end=END, target_body_sha256=sha(data),
                comparison=result, calls=calls(img, data, refs[1:]),
                callers=[caller(body(img, a), a, pos) for a, pos in CALLERS],
                dispatch=table(data, read(img, TABLE, 368), row, json.loads(REPORT.read_bytes())),
                native_unwind=unwind(img, indexed, row))


def replay():
    img = model.load_image(ROOT / "artifacts/node/115/hl-node", SHA)
    files = [RUST, PREVIOUS, ARMS, REPORT, PRIOR, HERE / "build.sh", CODE,
             *(root/f"Cargo.{ext}" for root in CARGO for ext in ("toml", "lock"))]
    return dict(target_sha256=SHA, inputs={str(p.relative_to(ROOT)): sha(p.read_bytes()) for p in files},
                baseline=original(img), records=[verify(img, frame(img), bytes.fromhex(ARCHIVE.read_text()))])


if __name__ == "__main__":
    report = replay()
    path = HERE / "records.json"
    if sys.argv[1:] == ["--export"]:
        path.write_bytes(archive(report))
    else:
        require(not sys.argv[1:] and path.read_bytes() == archive(report), "packet replay")
    row, = report["records"]
    print("Envelope", hex(START), row["comparison"])
    print("All 92 PC32 table entries,", len(row["calls"]), "calls,", len(row["callers"]),
          "callers and", len(row["native_unwind"]["call_sites"]), "LSDA ranges verified")
