"""Bind Serde Expected methods and their vtables to the two existing #115 censuses."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import json
from pathlib import Path
import re
import runpy
import struct
import subprocess

from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NAME = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-name/rebuild.py"))
PREV, LIFE, MD = NAME["PREV"], NAME["LIFE"], NAME["MD"]
require, read_va, sha = (NAME[k] for k in ("require", "read_va", "sha"))
W1 = HERE.parent / "RE-001-node115-first-party-debug-wave1-census"
W4 = HERE.parent / "RE-001-node115-first-party-wave4-consolidation"
TIME = "tuple struct Time"


def build(out):
    subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--offline", "--release",
                    "--manifest-path", HERE / "Cargo.toml", "--target-dir", out,
                    "--bin", "visitors", "--", "-Csave-temps"], cwd=ROOT, check=True)


def compiler(out):
    path, = (out / "release/deps").glob("visitors-*.visitors.*.rcgu.o")
    obj = NAME["Object"](path.read_bytes())
    tables = {}
    for index, section in enumerate(obj.secs):
        if not section["name"].startswith(".data.rel.ro.") or section["size"] != 32:
            continue
        (off, kind, add, method), = obj.rels(index)
        require((off, kind, add) == (24, 1, 0), "absolute method pointer")
        require(obj.section(index) == struct.pack("<4Q", 0, 0, 1, 0), "zero-sized visitor")
        require(method[2] not in tables, "distinct method")
        tables[method[2]] = obj.section(index)

    methods = {}
    for s in obj.syms:
        label, kind, sec, offset, length = s
        if kind != 2 or "serde_core..de..Expected$GT$3fmt" not in label:
            continue
        require(offset == 0 and length == len(obj.section(sec)) == 25, "whole Expected method")
        (off, kind, add, literal), = obj.rels(sec)
        require((off, kind, add) == (14, 2, -4), "PC32 reference")
        require(literal[3] == 0 and obj.secs[literal[2]]["name"].startswith(".rodata."), "literal")
        text = obj.section(literal[2]).decode("ascii")
        require(text not in methods and sec in tables, "one vtable per description")
        methods[text] = s, tables[sec]
    require(len(methods) == len(tables) == 29, "Expected implementors")
    return obj, methods


def prior():
    # Some old compiler symbols were selected by length only. Use the published
    # semantic labels, then require the entire old unlinked body to agree.
    results = {}
    for packet, fname, key in [(W1, "windows.json", "windows"), (W4, "census.json", "records")]:
        bodies = (packet / "bodies.bin").read_bytes()
        for row in json.loads((packet / fname).read_bytes())[key]:
            if row["component"] != "foundation":
                continue
            if packet == W1:
                if row["kind"] != "visitor_expecting":
                    continue
                va, offset, text = int(row["start"], 16), row["body_offset"], row["anchor"]
            else:
                if " expecting " not in row["label"]:
                    continue
                va, offset = row["start"], row["source_offset"]
                _, name, *tags = row["label"].split(" expecting ")[0].split()
                text = ("tuple struct " if name == "Time" or tags == ["tuple"] else "struct ") + name
            require(va not in results, "distinct windows")
            results[va] = text, bodies[offset:offset+25], row["target_body_sha256"]
    require(len(results) == 80, "two census subsets")
    return results


def vtables(image, section, starts):
    links = PREV["relative_relocations"](image)
    tables = defaultdict(list)
    lo = section["address"]
    for slot, va in sorted(links.items()):
        if va not in starts:
            continue
        base = slot - 24
        require(lo <= base and slot+8 <= lo+section["size"], "method slot in .data.rel.ro")
        require(all(base+i not in links for i in (0, 8, 16)), "unrelocated vtable header")
        tables[va].append(base)
    require(set(starts) == set(tables), "all methods addressed by vtables")
    return tables


def lea_targets(body, start):
    for ins in MD.disasm(body, start):
        if ins.mnemonic == "lea":
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    yield ins.address, ins.address + ins.size + op.mem.disp


def callers(code, base, frames, helpers):
    # Decode from the start of each containing FDE to reject embedded e8 bytes.
    starts = sorted(frames)
    found = defaultdict(dict)
    for match in re.finditer(b"\xe8", code[:-4]):
        offset = match.start()
        pc = base + offset
        dst = pc + 5 + struct.unpack_from("<i", code, offset+1)[0]
        if dst not in helpers:
            continue
        owner = starts[bisect_right(starts, pc)-1]
        if owner <= pc and pc+5 <= frames[owner]["end"]:
            part = code[owner-base:offset+5]
            if any(a == pc and n == 5 and op == "call" for a, n, op, _ in MD.disasm_lite(part, owner)):
                found[dst].setdefault(hex(owner), []).append(hex(pc))
    return found


def time_bindings(image, sections, frames, tables, methods, locations, api):
    # Neither literal is chosen by decoding a Time method. The ApiSecrets and
    # Bid/Ask siblings independently anchor the two runs in .rodata.
    early, late = locations
    require(early + len(TIME) == api[1], "Time followed by ApiSecrets")
    require(read_va(image, late+len(TIME), 8) == b"BBidAAsk", "Time followed by side variants")
    early_method, = (va for va in methods if va+32 == api[0])
    anchors = {}
    for va in methods:
        sibling = va + 32
        if sibling in frames and frames[sibling]["end"] == sibling+217:
            refs = dict(lea_targets(read_va(image, sibling, 217), sibling))
            if set(refs.values()) >= {late+len(TIME), late+len(TIME)+4}:
                anchors[va] = refs
    late_method, = anchors

    by_table = {addr: va for va in methods for addr in tables[va]}
    require(len(by_table) == 5, "one table for each Time method")
    section = sections[".text"]
    base = section["address"]
    code = read_va(image, base, section["size"])
    helpers = {}
    for start, f in frames.items():
        if f["end"] != start+114:
            continue
        for pc, address in lea_targets(code[start-base:start-base+114], start):
            if address in by_table:
                require(pc == start+32 and start not in helpers, "error helper vtable load")
                helpers[start] = by_table[address]
    require(len(helpers) == 4 and set(helpers.values()) == set(methods)-{early_method}, "four helpers")
    incoming = callers(code, base, frames, helpers)
    shared = {method for start, method in helpers.items() if len(incoming[start]) == 37}
    isolated, = (method for start, method in helpers.items() if len(incoming[start]) == 1)
    require(len(shared) == 3 and late_method in shared, "repeated Bid/Ask-adjacent cohort")
    # The isolated method and a shared method are adjacent in the table order.
    require(tables[isolated][0]+32 in {tables[m][0] for m in shared}, "paired Time tables")
    bindings = {va: late if va in shared else early for va in methods}
    companion = [dict(start=hex(a), method=hex(v), callers=incoming[a]) for a, v in sorted(helpers.items())]
    report = dict(api_neighbor=hex(api[0]), side_neighbor=hex(late_method+32),
                  side_references={hex(pc): hex(dst) for pc, dst in anchors[late_method].items()},
                  error_helpers=companion)
    return bindings, report


def placements(image, sections, frames, tables, old):
    ro = sections[".rodata"]
    pool = read_va(image, ro["address"], ro["size"])
    methods = defaultdict(list)
    for va in sorted(old):
        methods[old[va][0]].append(va)
    choices, selected = {}, {}
    for text, group in methods.items():
        # Reject element-count diagnostics, tuple suffixes and the longer
        # Unvalidated family. The latter has a capitalized type-name extension.
        pattern = rb"(?<!tuple )" + re.escape(text.encode()) + rb"(?! with )"
        if text == "tuple struct Unvalidated":
            pattern += rb"(?![A-Z])"
        hits = [ro["address"]+m.start() for m in re.finditer(pattern, pool)]
        choices[text] = hits
        if text != TIME:
            for va, addr in zip(group, hits*len(group) if len(hits) == 1 else hits, strict=True):
                selected[va] = addr

    api, = methods["struct ApiSecrets"]
    times, details = time_bindings(image, sections, frames, tables, methods[TIME], choices[TIME],
                                   (api, selected[api]))
    selected.update(times)
    require(set(selected) == set(old), "literal assignment")
    return selected, choices, details


def link(code, start, destination):
    require(code[14:18] == bytes(4), "unlinked PC32 field")
    return code[:14] + struct.pack("<i", destination - 4 - (start + 14)) + code[18:]


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115 SHA-256")
    obj, methods = compiler(out)
    old = prior()
    require(set(methods) == {text for text, _, _ in old.values()}, "compiler labels from both packets")
    sections = {s["name"]: s for s in PREV["sections"](image)}
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    tables = vtables(image, sections[".data.rel.ro"], old)
    selected, choices, time = placements(image, sections, frames, tables, old)
    before, after, records = bytearray(), bytearray(), []
    rels = [dict(offset=14, kind=2, width=4, addend=-4)]
    for va, (text, previous, digest) in sorted(old.items()):
        symbol, table = methods[text]
        code = obj.symbol_bytes(symbol)
        require(code == previous and frames[va]["end"] == va+len(code), "previous object and FDE")
        dst = selected[va]
        linked = link(code, va, dst)
        native = read_va(image, va, len(code))
        require(sha(native) == digest and linked == native, f"raw comparison at {va:#x}")
        for address in tables[va]:
            # The last word is an R_X86_64_RELATIVE addend checked by vtables().
            require(read_va(image, address, 24) == table[:24], "vtable data")
        unwind = LIFE["program_frames"](image, frames[va], obj, symbol)
        require(unwind["source_cie"] == unwind["target_cie"] and unwind["lsda"] is None, "CIE/LSDA")
        comparison = PREV["compare"](code, native, rels)
        require(comparison["relocation_qualified"], "unlinked comparison")
        alternatives = [v for v in choices[text] if v != dst]
        wrong = alternatives[0] if alternatives else dst+1
        bad = link(code, va, wrong)
        mismatch = [i for i, (a, b) in enumerate(zip(bad, native, strict=True)) if a != b]
        require(mismatch and PREV["compare"](bad, native, rels)["relocation_qualified"], "wrong data")
        records.append(dict(start=hex(va), offset=len(after), length=len(code), text=text, symbol=symbol[0],
                            vtables=[hex(a) for a in tables[va]], destination=hex(dst),
                            source_sha256=sha(code), linked_sha256=sha(linked), comparison=comparison,
                            wrong_destination=hex(wrong), wrong_mismatches=mismatch, unwind=unwind))
        before.extend(code)
        after.extend(linked)
    equal = sum(rec["comparison"]["raw_equal_bytes"] for rec in records)
    count = sum(map(len, tables.values()))
    print(f"{len(methods)} descriptions, {len(records)} FDEs, {count} vtables")
    print(f"{equal}/{len(after)} equal before PC32, {len(after)}/{len(after)} after, {len(records)} controls")
    report = dict(target_sha256=sha(image), compiler=subprocess.check_output(
        ["rustc", "+1.95.0", "-vV"], text=True).strip(), lock_sha256=sha((HERE / "Cargo.lock").read_bytes()),
        unlinked_sha256=sha(before), linked_sha256=sha(after), raw_equal_before=equal, vtable_count=count,
        relocation=rels[0], time=time, records=records)
    (out / "unlinked.bin").write_bytes(before)
    (out / "linked.bin").write_bytes(after)
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    build(dest)
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for archive in ("unlinked.bin", "linked.bin"):
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("Reproduced both archives and the comparison report")
