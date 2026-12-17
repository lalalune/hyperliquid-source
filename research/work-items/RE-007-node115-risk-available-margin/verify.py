"""RE-007 static comparison of node 115 0x3beb700 (UserState::available_margin) and its cross-margin
fold 0x3beb980 with a clean-room rebuild.

Reads the captured binary as data only and never runs it. Needs rustc 1.95.0 and readelf.
Usage: python3 verify.py [--write]
"""
import argparse
import json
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


def section(blob, row):
    return blob[row["offset"]:row["offset"] + row["size"]]


def build():
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([*BUILD, "--out-dir", tmp], cwd=ROOT, check=True, capture_output=True)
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
        folds = []
        for other in objs:
            blob = other.read_bytes()
            osecs = {s["name"]: s for s in sections(blob)}
            for n in osecs:
                if n.startswith(".text.") and FOLD_MARK in n:
                    rel = subprocess.check_output(["readelf", "-rW", str(other)], text=True)
                    block = rel.split("'.rela" + n + "'")[1].split("Relocation section")[0]
                    callees = sorted({line.split()[4] for line in block.splitlines()[2:] if len(line.split()) > 4})
                    folds.append((section(blob, osecs[n]), callees))
        require(len(folds) == 1, "one object holds cross_summary")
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
    return code, relocs, dests, sorted(search_sizes), len(objs), folds[0]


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


def measure():
    image, secs, dyn, read_va = target_image()
    fdes = eh_frame_records(image)[1]
    fde, = [r for r in fdes if r["start"] == START]
    require(fde["end"] == END, "target FDE")
    delta = secs[".text"]["offset"] - secs[".text"]["address"]
    target = image[START + delta:END + delta]
    version = subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True)
    require("LLVM version: 22.1.2" in version and "host: x86_64-unknown-linux-gnu" in version, "compiler")
    first = build()
    require(first == build(), "rebuild drift")
    code, relocs, dests, search_sizes, objects, (fold, fold_callees) = first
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
               sources={p: digest((ROOT / p).read_bytes()) for p in SOURCES},
               records=[record, fold_record(image, fdes, delta, fold, fold_callees, len(code), objects)])
    return code + fold, doc


def target_direct_calls(image, delta, start, end):
    body = image[start + delta:end + delta]
    out = []
    for i in range(len(body) - 4):
        if body[i] == 0xE8:
            dst = start + i + 5 + struct.unpack_from("<i", body, i + 1)[0]
            if dst == BTREE_NEXT:
                out.append(hex(start + i))
    return out


def fold_record(image, fdes, delta, fold, callees, offset, objects):
    fde, = [r for r in fdes if r["start"] == FOLD_START]
    require(fde["end"] == FOLD_END, "fold FDE")
    target = image[FOLD_START + delta:FOLD_END + delta]
    calls = target_direct_calls(image, delta, FOLD_START, FOLD_END)
    require(calls == ["0x3bebb05"], "target fold calls btree Iter::next once")
    require(not any("btree" in c and "4next" in c for c in callees), "build inlines the btree Iter::next step")
    return dict(id="node115-risk-available-margin-cross-3beb980", component="risk",
                role="UserState cross-margin account fold: walk positions, skip isolated unless all, saturating sums of per-position figures (extent mismatch: built size differs from 994 B)",
                function="probe::am::cross_summary", start=FOLD_START, end=FOLD_END, fde=fde,
                file_offset=FOLD_START + delta, source_offset=offset, built_bytes=len(fold),
                target_fde_bytes=FOLD_END - FOLD_START, source_body_sha256=digest(fold),
                target_body_sha256=digest(target), status="unmatched-extent", relocations=None,
                target_btree_next_calls=calls, build_callees=callees, codegen_objects=objects,
                note=("Target calls btree_map::Iter<u64, Position>::next 0x37c5ba0 (548 B, 16 direct callers) out of "
                      "line; this single-crate build inlines that step through crate-local ThinLTO, so the extents "
                      "differ. Extent mismatch only: no byte comparison or credit."))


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
    fold_rec = doc["records"][1]
    fold = bodies[fold_rec["source_offset"]:fold_rec["source_offset"] + fold_rec["built_bytes"]]
    require(len(bodies) == fold_rec["source_offset"] + fold_rec["built_bytes"] == rec["built_bytes"] + len(fold),
            "bodies layout")
    require((fold_rec["start"], fold_rec["end"]) == (FOLD_START, FOLD_END) and fold_rec["relocations"] is None, "fold record")
    require(any(r["start"] == FOLD_START and r["end"] == FOLD_END for r in fdes), "fold FDE")
    require(digest(fold) == fold_rec["source_body_sha256"], "fold body digest")
    require(digest(image[FOLD_START + delta:FOLD_END + delta]) == fold_rec["target_body_sha256"], "fold target digest")
    require(target_direct_calls(image, delta, FOLD_START, FOLD_END) == fold_rec["target_btree_next_calls"], "fold calls")
    require(fold_rec["built_bytes"] != fold_rec["target_fde_bytes"], "fold is an extent mismatch")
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
    for name, want in doc["sources"].items():
        require(digest((ROOT / name).read_bytes()) == want, f"source digest {name}")
    return rec


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="rebuild and rewrite bodies.bin and records.json")
    parser.add_argument("--rebuild", action="store_true", help="rebuild twice and require the committed files")
    args = parser.parse_args()
    if args.write or args.rebuild:
        code, doc = measure()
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
    fold = json.loads((HERE / "records.json").read_text())["records"][1]
    print(f"{HERE.name} {fold['start']:#x}..{fold['end']:#x}: extent mismatch, target FDE {fold['target_fde_bytes']} B, "
          f"built cross_summary {fold['built_bytes']} B; target calls btree Iter::next at {fold['target_btree_next_calls']}, "
          f"build inlines it; no byte comparison")
