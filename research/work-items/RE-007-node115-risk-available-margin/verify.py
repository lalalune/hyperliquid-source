"""RE-007 static comparison of node 115 0x3beb700 (UserState::available_margin) and its cross-margin
fold 0x3beb980, deficit list 0x3beb390 and shortfall fold 0x3bebd70 with a clean-room rebuild.

Reads the captured binary as data only and never runs it. Needs rustc 1.95.0 and readelf.
Usage: python3 verify.py [--write]
"""
import argparse
import json
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require
from elf_index import sections
from fde_extents import eh_frame_records

NODE = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "src/node115-risk-available-margin"
SOURCES = [CRATE + "/src/lib.rs", CRATE + "/src/am.rs", "src/clearinghouse/src/position_summary.rs",
           "src/clearinghouse/src/margin_resolver.rs", "src/clearinghouse/src/margin_tiers.rs",
           "src/clearinghouse/src/margin_user_state.rs"]
BUILD = ["rustc", "+1.95.0", "--crate-name", "probe", "--crate-type=lib", "--edition=2021",
         "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "codegen-units=16",
         "--emit=obj", CRATE + "/src/lib.rs"]
MARK = "2am9UserState16available_margin17h"
FOLD_MARK = "2am13cross_summary17h"
FOLD_START, FOLD_END = 0x3beb980, 0x3bebd62
NOTE = ("Target calls btree_map::Iter<u64, Position>::next 0x37c5ba0 (548 B, 16 direct callers) out of line; "
        "this single-crate build inlines that step (rustc emits an available_externally copy into the caller "
        "codegen unit, experiments.py), so the extents differ. Extent mismatch only: no byte comparison or credit.")
EXTENTS = [
    dict(mark=FOLD_MARK, start=FOLD_START, end=FOLD_END, calls=["0x3bebb05"],
         id="node115-risk-available-margin-cross-3beb980", function="probe::am::cross_summary",
         role="UserState cross-margin account fold: walk positions, skip isolated unless all, saturating sums of "
              "per-position figures (extent mismatch: built size differs from 994 B)"),
    dict(mark="2am9UserState15margin_deficits17h", start=0x3beb390, end=0x3beb700, calls=["0x3beb615"],
         id="node115-risk-available-margin-deficits-3beb390", function="probe::am::UserState::margin_deficits",
         role="UserState margin deficit list: cross available margin (fold 0x3beb980, subtraction inlined) then "
              "available_margin 0x3beb700 per isolated position, pushing 48-byte records for negative values "
              "(extent mismatch: built size differs from 880 B)"),
    dict(mark="2am17initial_shortfall17h", start=0x3bebd70, end=0x3bec0f2, calls=["0x3bebed5"],
         id="node115-risk-available-margin-shortfall-3bebd70", function="probe::am::initial_shortfall",
         role="UserState initial-margin shortfall: balance plus notional minus notional/leverage for cross "
              "positions and underwater isolated positions, returning max(0, -total) "
              "(extent mismatch: built size differs from 898 B)"),
]
BTREE_NEXT = 0x37c5ba0
START, END = 0x3beb700, 0x3beb972
GOT_CALLS = [
    ("2am13cross_summary17h", 0x3beb980, "cross-margin account fold (window 2, extent mismatch)"),
    ("16position_summary17report_saturation17h", 0x4524e40, "saturation report, same slot as 0x448b800"),
    ("16position_summary7summary17h", 0x448b800, "position margin summary (RE-007-node115-position-summary)"),
    ("4core6result13unwrap_failed", 0x1680c30, "Result::unwrap failure (msg, len 43, dyn Debug, Location)"),
    ("4core9panicking5panic", 0x1680e60, "core panic (msg, len 40, Location)"),
    ("4core9panicking18panic_bounds_check", 0x1680cbf, "bounds-check panic (index, len, Location)"),
]
DIRECT = ("16binary_search_by17h", 0x455cb20)
EXPECTED_DIFFS = [45, 294]
LOCATIONS = [["l1/src/qtys/impl_ntl.rs", 70, 1], ["l1/src/qtys/mod.rs", 847, 1],
             ["l1/src/clearinghouse/user_state.rs", 89, 60], ["l1/src/clearinghouse/oracle/oracle.rs", 433, 18]]
STRINGS = [b"called `Result::unwrap()` on an `Err` value", b"internal error: entered unreachable code"]


# ThinLTO promotes local symbols with a module-hash suffix that depends on the build environment;
# only the stem is evidence, so the suffix is normalized.
LLVM_SUFFIX = re.compile(r"\.llvm\.[0-9]+$")

def section(blob, row):
    return blob[row["offset"]:row["offset"] + row["size"]]


# The two clearinghouse changes only inserted lines. Invert them in memory
# for this historical packet, after authenticating the entire current files.
# Line numbers are 1-based, inclusive, in the pinned current sources.
INSERTIONS = {
    "src/clearinghouse/src/margin_resolver.rs":
        ("480b7e2d5983cfc65ce2384b714a0d7f0c15323ee419a701efa2d3f67119d8a8", [(192, 194)]),
    "src/clearinghouse/src/margin_tiers.rs":
        ("752bb291c5ed80e09afa0dc76c27bd7872ed2c4fdf6c638073de775802475739", [(46, 55), (66, 79)]),
    # The isolated-bounds unit test added by 20748465e9. It is not compiled here.
    "src/node115-risk-available-margin/src/am.rs":
        ("7597c289d0d64496a71de314ad17e2da7717a1d7f2f61eb5222006d893a760a3", [(319, 341)]),
    # 50424c6c2d added this comment and the unused Default derive undone below.
    "src/clearinghouse/src/margin_user_state.rs":
        ("a7b851a9e3e9ebd22aec49018d0b37ba0c433fbd581ca41877b8a7c20e6b94a0", [(63, 64)]),
}
USER_STATE = "src/clearinghouse/src/margin_user_state.rs"
OWNED = "src/clearinghouse/src/margin_owned.rs"
AM = CRATE + "/src/am.rs"
AM_DIGEST = "f6f6a1b634f886bbc98fa7fe267e98edbce680eb561558c34f6050033077beec"
PRE_MODE_REPORT = "ebcf0da316501153fcf52b9890faf605dfe86c168b3ffc90c4a5fbe0ad8ed704"
LIVE_REPORT = "6954496115dd6f1f9b68e4417044e8ef2d0e6ac5b44c0d3bcd0fb13a41e0a884"
LIVE_BODIES = "9e5917680ad970979874e653347a3648a1a3e0cc828370f99471ac7a266796d7"


def packet_sources(root=ROOT):
    expected = json.loads((HERE / "records.json").read_bytes())["sources"]
    require(set(expected) == set(SOURCES), "source inventory")
    require(digest((root / OWNED).read_bytes()) == "c54cd1d1fc3681efaf7a881fb17b370307c99de2039883b281b4dd1f3ccea8bf",
            f"source digest {OWNED}")
    result = {}
    for name in SOURCES:
        data = (root / name).read_bytes()
        if name in INSERTIONS:
            pin, spans = INSERTIONS[name]
            require(digest(data) == pin, f"current source digest {name}")
            lines = data.splitlines(keepends=True)
            for first, last in reversed(spans):
                del lines[first - 1:last]
            data = b"".join(lines)
        if name == USER_STATE:
            data = data.replace(b"#[derive(Clone, Debug, Default, PartialEq, Eq)]\npub struct MarginTable",
                                b"#[derive(Clone, Debug, PartialEq, Eq)]\npub struct MarginTable", 1)
        if name == AM:
            # Invert only the two mode predicates from #12995 for the archived
            # build. Authenticate the full file on both sides of the edit.
            require(digest(data) == AM_DIGEST, f"current source digest {name}")
            data = data.replace(b"if !all && pos.mode == 1 {", b"if !all && pos.mode != 0 {", 1)
            data = data.replace(b"if pos.mode != 1 {", b"if pos.mode == 0 {", 1)
        require(digest(data) == expected[name], f"source digest {name}")
        result[name] = data
    return result


def build(root=ROOT):
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "--out-dir", tmp], cwd=root, check=True, capture_output=True)
        objs = sorted(Path(tmp).glob("*.o"))
        hits = []
        for path in objs:
            blob = path.read_bytes()
            secs = {s["name"]: s for s in sections(blob)}
            names = [n for n in secs if n.startswith(".text.") and MARK in n]
            if names:
                hits.append((path, blob, secs, names[0]))
        require(len(hits) == 1, "one object holds available_margin")
        path, obj, secs, name = hits[0]
        symbols = subprocess.check_output(["readelf", "-Ws", str(path)], text=True)
        folds = dict()
        for other in objs:
            blob = other.read_bytes()
            osecs = {s["name"]: s for s in sections(blob)}
            for n in osecs:
                marks = [e["mark"] for e in EXTENTS if e["mark"] in n]
                if n.startswith(".text.") and marks:
                    rel = subprocess.check_output(["readelf", "-rW", str(other)], text=True)
                    block = rel.split("'.rela" + n + "'")[1].split("Relocation section")[0]
                    callees = sorted({LLVM_SUFFIX.sub(".llvm.N", line.split()[4]) for line in block.splitlines()[2:] if len(line.split()) > 4})
                    require(marks[0] not in folds, "one body per extent record")
                    folds[marks[0]] = (section(blob, osecs[n]), callees)
        require(sorted(folds) == sorted(e["mark"] for e in EXTENTS), "every extent record built")
        search_sizes = []
        for other in objs:
            blob = other.read_bytes()
            search_sizes += [s["size"] for s in sections(blob)
                             if s["name"].startswith(".text.") and DIRECT[0] in s["name"]]
    names = {int(line.split()[0][:-1]): line.split() for line in symbols.splitlines()
             if line.lstrip()[:1].isdigit()}
    code = section(obj, secs[name])
    sym, = [row for row in names.values() if row[-1] == name[6:]]
    require(sym[3] == "FUNC" and int(sym[2]) == len(code), "symbol extent")
    relocs, dests = [], []
    for off, info, addend in struct.iter_unpack("<QQq", section(obj, secs[".rela" + name])):
        relocs.append(dict(offset=off, kind=info & 0xffffffff, width=4, addend=addend))
        dest = names[info >> 32][-1]
        literal = section(obj, secs[dest]).rstrip(b"\0") if dest.startswith(".rodata.") else None
        dests.append((dest, literal))
    return code, relocs, dests, sorted(search_sizes), len(objs), folds


def target_image():
    image = (ROOT / NODE).read_bytes()
    require(digest(image) == SHA, "wrong target")
    secs = {s["name"]: s for s in sections(image)}
    dyn = {addr: value for addr, kind, value in struct.iter_unpack(
        "<QQq", section(image, secs[".rela.dyn"])) if kind == 8}

    def read_va(va, n):
        for s in secs.values():
            if s["address"] and s["address"] <= va < s["address"] + s["size"] and s["name"] != ".bss":
                pos = s["offset"] + va - s["address"]
                return image[pos:pos + n]
        raise ValueError(f"unmapped {va:#x}")
    return image, secs, dyn, read_va


def resolve(code, relocs, dests, target, dyn, fdes, read_va):
    fields, got_seen, loc_seen, str_seen = [], [], [], []
    for row, (dest, literal) in zip(relocs, dests):
        off, kind = row["offset"], row["kind"]
        require(row["addend"] == -4, "addend")
        linked = START + off + 4 + struct.unpack_from("<i", target, off)[0]
        entry = dict(offset=off, kind=kind, source_symbol=dest, linked=hex(linked))
        if kind == 9:
            match = [g for g in GOT_CALLS if g[0] in dest]
            require(len(match) == 1, f"unknown GOT callee {dest}")
            require(target[off - 2:off] == b"\xff\x15", "indirect call through GOT")
            require(dyn.get(linked) == match[0][1], f"GOT slot {linked:#x} for {dest}")
            require(any(r["start"] == match[0][1] for r in fdes), "callee FDE")
            entry.update(slot_value=hex(dyn[linked]), role=match[0][2])
            got_seen.append(match[0][1])
        elif kind == 4:
            require(DIRECT[0] in dest and linked == DIRECT[1] and target[off - 1] == 0xE8, "direct search call")
            entry.update(role="VecDeque::binary_search_by instance, registered in another window")
        elif kind == 2 and dest.startswith(".rodata."):
            require(read_va(linked, len(literal)) == literal and literal in STRINGS, "string literal")
            entry.update(literal=literal.decode())
            str_seen.append(literal)
        elif kind == 2 and dest.startswith(".data.rel.ro."):
            ln, line, col = struct.unpack_from("<QII", read_va(linked, 24), 8)
            if linked in dyn and 0 < ln < 200 and line:
                where = [read_va(dyn[linked], ln).decode(), line, col]
                entry.update(location=where)
                loc_seen.append(where)
            else:
                entry.update(role="dyn Debug vtable of the unwrap error (contents not compared)")
        else:
            raise ValueError(f"unexpected relocation {row}")
        fields.append(entry)
    require(sorted(got_seen) == sorted(g[1] for g in GOT_CALLS), "all GOT callees")
    require(sorted(loc_seen) == sorted(LOCATIONS), "panic locations")
    require(sorted(str_seen) == sorted(STRINGS), "strings")
    return fields


def measure(root=ROOT):
    image, secs, dyn, read_va = target_image()
    fdes = eh_frame_records(image)[1]
    fde, = [r for r in fdes if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")
    first = build(root)
    require(first == build(root), "rebuild drift")
    code, relocs, dests, search_sizes, objects, folds = first
    require(len(code) == END - START, "extent")
    search_fde, = [r for r in fdes if r["start"] == DIRECT[1]]
    require(search_fde["end"] - DIRECT[1] in search_sizes, "binary_search_by size equals the 0x455cb20 FDE")
    fields = resolve(code, relocs, dests, target, dyn, fdes, read_va)
    result = compare(code, target, relocs)
    diffs = result["non_relocation_difference_offsets"]
    require(not EXPECTED_DIFFS or diffs == EXPECTED_DIFFS, "difference set")
    rejected = []
    flipped = target[:0x20] + bytes([target[0x20] ^ 1]) + target[0x21:]
    for label, src, dst, rel in [("short source", code[:-1], target, relocs),
                                 ("missing relocation", code, target, relocs[1:]),
                                 ("flipped opcode", code, flipped, relocs)]:
        try:
            require(compare(src, dst, rel)["non_relocation_difference_offsets"] == diffs, "difference set")
        except ValueError:
            rejected.append(label)
        else:
            raise ValueError(f"accepted {label}")
    record = dict(id="node115-risk-available-margin-3beb700", component="risk",
                  role="UserState::available_margin", function="probe::am::UserState::available_margin",
                  start=START, end=END, fde=fde, file_offset=START + delta, source_offset=0,
                  built_bytes=len(code), source_body_sha256=digest(code), target_body_sha256=digest(target),
                  relocations=relocs, fields=fields,
                  differences=[dict(offset=o, source=hex(code[o]), target=hex(target[o])) for o in diffs],
                  rejected=rejected, codegen_objects=objects, **result)
    doc = dict(work_item=HERE.name, target=NODE, target_sha256=SHA, component="risk", crate=CRATE,
               compiler=version, build=BUILD + ["--out-dir", "TMPDIR"],
               sources={p: digest((root / p).read_bytes()) for p in SOURCES},
               records=[record])
    bodies = code
    for spec in EXTENTS:
        body, callees = folds[spec["mark"]]
        doc["records"].append(extent_record(spec, image, fdes, delta, body, callees, len(bodies), objects))
        bodies += body
    return bodies, doc


def target_direct_calls(image, delta, start, end):
    body = image[start + delta:end + delta]
    out = []
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            dst = start + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if dst == BTREE_NEXT:
                out.append(hex(start + i))
    return out


def extent_record(spec, image, fdes, delta, body, callees, offset, objects):
    start, end = spec["start"], spec["end"]
    fde, = [r for r in fdes if r["start"] == start]
    require(fde["end"] == end, "extent FDE")
    target = image[start + delta:end + delta]
    calls = target_direct_calls(image, delta, start, end)
    require(calls == spec["calls"], "target calls btree Iter::next")
    require(not any("btree" in c and "4next" in c for c in callees), "build inlines the btree Iter::next step")
    return dict(id=spec["id"], component="risk", role=spec["role"], function=spec["function"],
                start=start, end=end, fde=fde, file_offset=start + delta, source_offset=offset,
                built_bytes=len(body), target_fde_bytes=end - start, source_body_sha256=digest(body),
                target_body_sha256=digest(target), status="unmatched-extent", relocations=None,
                target_btree_next_calls=calls, build_callees=callees, codegen_objects=objects, note=NOTE)


def owned_build(root, report_digest):
    bodies, report = measure(root)
    if root == ROOT:
        # packet_sources() has pinned these live files and undone their later
        # edits. Name the undone files, so that any change in the built code
        # or its relocations still differs from the recorded report.
        report["sources"][AM] = AM_DIGEST
        report["sources"][USER_STATE] = json.loads((HERE / "records.json").read_bytes())["sources"][USER_STATE]
    report["sources"][OWNED] = digest((root / OWNED).read_bytes())
    require(digest((json.dumps(report, indent=2) + "\n").encode()) == report_digest, "owned report drift")
    return bodies


def replay():
    with tempfile.TemporaryDirectory() as tmp:
        for name, data in packet_sources().items():
            path = Path(tmp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
        code, doc = measure(Path(tmp))
        # Reproduce the previous seven-file comparison, keeping its complete
        # report and byte equality check even after the new mode predicates.
        for name in (set(INSERTIONS) - {AM, USER_STATE}) | {OWNED}:
            (Path(tmp) / name).write_bytes((ROOT / name).read_bytes())
        require(owned_build(Path(tmp), PRE_MODE_REPORT) == code, "pre-#12995 bodies drift")
    current = owned_build(ROOT, LIVE_REPORT)
    require(digest(current) == LIVE_BODIES, "current bodies drift")
    print(f"Pre-#12995 and archived builds agree on {len(code)} bytes. "
          f"Current build verified separately ({len(current)} bytes).")
    return code, doc


def check_committed():
    image, secs, dyn, read_va = target_image()
    doc = json.loads((HERE / "records.json").read_text())
    rec = doc["records"][0]
    require(doc["target_sha256"] == SHA and (rec["start"], rec["end"]) == (START, END), "record identity")
    fdes = eh_frame_records(image)[1]
    require(any(r["start"] == START and r["end"] == END for r in fdes), "target FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    bodies = (HERE / "bodies.bin").read_bytes()
    code = bodies[:rec["built_bytes"]]
    require([(r["id"], r["start"], r["end"]) for r in doc["records"][1:]]
            == [(e["id"], e["start"], e["end"]) for e in EXTENTS], "extent records")
    offset = rec["built_bytes"]
    for spec, other in zip(EXTENTS, doc["records"][1:]):
        start, end = spec["start"], spec["end"]
        require(other["source_offset"] == offset and other["relocations"] is None, "extent record layout")
        body = bodies[offset:offset + other["built_bytes"]]
        offset += other["built_bytes"]
        require(any(r["start"] == start and r["end"] == end for r in fdes), "extent FDE")
        require(digest(body) == other["source_body_sha256"], "extent body digest")
        require(digest(image[start + delta:end + delta]) == other["target_body_sha256"], "extent target digest")
        require(target_direct_calls(image, delta, start, end) == other["target_btree_next_calls"] == spec["calls"],
                "extent calls")
        require(other["built_bytes"] != other["target_fde_bytes"] == end - start, "extent mismatch")
    require(len(bodies) == offset, "bodies layout")
    require(digest(code) == rec["source_body_sha256"] and digest(target) == rec["target_body_sha256"], "digests")
    result = compare(code, target, rec["relocations"])
    require(all(rec[k] == v for k, v in result.items()), "committed metrics")
    require(result["non_relocation_difference_offsets"] == EXPECTED_DIFFS, "difference set")
    for field in rec["fields"]:
        off = field["offset"]
        require(int(field["linked"], 16) == START + off + 4 + struct.unpack_from("<i", target, off)[0], "linked")
        if "slot_value" in field:
            require(dyn.get(int(field["linked"], 16)) == int(field["slot_value"], 16), "GOT slot")
        if "literal" in field:
            lit = field["literal"].encode()
            require(read_va(int(field["linked"], 16), len(lit)) == lit, "literal")
    packet_sources()
    return rec


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rebuild and rewrite bodies.bin and records.json")
    parser.add_argument("--rebuild", action="store_true", help="rebuild twice and require the committed files")
    args = parser.parse_args()
    if args.write or args.rebuild:
        code, doc = replay()
        text = json.dumps(doc, indent=2) + "\n"
        if args.write:
            (HERE / "bodies.bin").write_bytes(code)
            (HERE / "records.json").write_text(text)
        require((HERE / "bodies.bin").read_bytes() == code, "bodies.bin drift")
        require((HERE / "records.json").read_text() == text, "records.json drift")
    rec = check_committed()
    print(f"{HERE.name} {SHA} {rec['start']:#x}..{rec['end']:#x}: {rec['bytes']} B, "
          f"{rec['raw_equal_bytes']} raw equal, {rec['equal_non_relocation_bytes']}/{rec['non_relocation_bytes']} "
          f"non-relocation bytes equal (differing offsets {rec['non_relocation_difference_offsets']}), "
          f"relocation_qualified={rec['relocation_qualified']}, {len(rec['fields'])} relocation fields resolved"
          + (", rebuilt twice identical, rejected " + str(rec['rejected']) if args.write or args.rebuild else ""))
    for o in json.loads((HERE / "records.json").read_text())["records"][1:]:
        name = o["function"].split("::")[-1]
        print("%s %#x..%#x: extent mismatch, target FDE %d B, built %s %d B; target calls btree Iter::next at %s, "
              "build inlines it; no byte comparison" % (HERE.name, o["start"], o["end"], o["target_fde_bytes"], name,
                                                        o["built_bytes"], o["target_btree_next_calls"]))
