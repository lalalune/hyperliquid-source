"""Reconstruct the #115 multisig method's links with the dispatcher withheld."""
import argparse
from collections import defaultdict
import hashlib
from io import BytesIO
import json
from pathlib import Path
import re
import runpy
import struct
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PACKETS = HERE.parent
PRIOR = PACKETS / "RE-010-i3912-multisig-payload-match"
sys.path[:0] = [str(PRIOR), str(ROOT / "tools")]
import action_wire_signing_digest_115 as model
from byte_progress import compare
from generate import source

DISPATCH = 0x36c3180
END = DISPATCH + 8648
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(doc):
    return (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode()


def int32(data, off):
    return struct.unpack_from("<i", data, off)[0]


def destination(data, base, off):
    return base + off + 4 + int32(data, off)


def frame(data, pos):
    size = int32(data, pos)
    require(0 < size < 4096 and pos + 4 + size <= len(data), "frame size")
    return data[pos:pos+4+size]


def rebuild():
    from verify import ELFFile, build, RUST, FLAGS
    import subprocess
    compiler = subprocess.check_output(RUST[:2] + ["-vV"], text=True)
    require("host: x86_64-unknown-linux-gnu" in compiler and "release: 1.95.0" in compiler
            and "LLVM version: 22.1.2" in compiler, "compiler")
    code = source()
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        raw, output = build(Path(folder), code)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        require((raw, output) == build(Path(folder), code), "repeat object / synthetic probe")
    elf = ELFFile(BytesIO(raw))
    symtab = elf.get_section_by_name(".symtab")
    require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "object")

    def operands(section):
        s = elf.get_section_by_name(".rela" + section)
        require(elf.get_section(s["sh_info"]).name == section, "RELA section")
        for r in s.iter_relocations():
            symbol = symtab.get_symbol(r["r_info_sym"])
            name = symbol.name or elf.get_section(symbol["st_shndx"]).name
            require(symbol["st_value"] == 0, "symbol offset")
            yield dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                       symbol=name, addend=r["r_addend"])

    layout = {}
    original = bytearray()
    unwind = elf.get_section_by_name(".eh_frame").data()
    for role in ["dispatch", "finish"]:
        sym, = [s for s in symtab.iter_symbols() if (s.name == "dispatch" if role == "dispatch"
                                                     else "6finish17h" in s.name)]
        section = elf.get_section(sym["st_shndx"])
        require(section.name == ".text." + sym.name and sym["st_info"]["type"] == "STT_FUNC"
                and sym["st_value"] == 0 and len(section.data()) == sym["st_size"], role)
        original.extend(section.data())
        rel, = [r for r in operands(".eh_frame") if r["symbol"] == section.name]
        require((rel["kind"], rel["addend"]) == (2, 0), "frame RELA")
        pos = rel["offset"] - 8
        fde = frame(unwind, pos)
        cie = frame(unwind, pos + 4 - int32(fde, 4))
        require(fde[8:12] == bytes(4) and int32(fde, 12) == sym["st_size"], "frame extent")
        layout[role] = dict(fields=list(operands(section.name)), fde=fde.hex(), cie=cie.hex())
    require(original == bytes.fromhex((PRIOR / "rebuilt.hex").read_text()), "unlinked Rust code")
    table = elf.get_section_by_name(".rodata.dispatch")
    require(table.data() == bytes(368) and table["sh_addralign"] == 4, "unlinked jump table")
    return dict(compiler=compiler, rust=RUST + FLAGS, object_sha256=digest(raw),
                source_sha256=digest(code.encode()), replay_sha256=digest(output),
                scenarios=len(output.splitlines()), table=list(operands(table.name)), **layout)


def code_at(img, va):
    _, end = img.exact_fde(va)
    require(end <= DISPATCH or va >= END, "held-out function")
    pos = img.offset(va)
    return img.blob[pos:pos + end - va]


def typed_links(img, by_length):
    # No dispatcher, arm study, prior slot, destination, VA, or target bytes
    # from the receiver records participate in matching.
    schema = (ROOT / "src/action-wire/src/user.rs").read_text()
    user = {int(i): name for name, i in re.findall(r"^    (\w+)\((\d+)\) \{", schema, re.M)}
    layouts = runpy.run_path(str(PACKETS / "RE-005-node115-action-signing/verify.py"))["layouts"]()
    results = {}
    for family in ["owned", "fixed"]:
        path = PACKETS / f"RE-010-i3912-payload-{family}-checks"
        blob = bytes.fromhex((path / "rebuilt.hex").read_text())
        doc = json.loads((path / "records.json").read_bytes())
        require(doc["target_sha256"] == SHA and len(doc["records"]) == 10, "receiver source")
        rows = sorted(doc["records"], key=lambda r: r["source_offset"])
        for row, stop in zip(rows, [r["source_offset"] for r in rows[1:]] + [len(blob)]):
            i = row["index"]
            name = user[i]
            wrapper, _, fields = layouts[name, True]
            require(name == row["action"] and i not in results
                    and {"payloadMultiSigUser", "outerSigner"} <= fields.keys(), "typed identity")
            img.exact_fde(wrapper)
            body = blob[row["source_offset"]:stop]
            require(digest(body) == row["source_body_sha256"], "receiver source hash")
            rels = row["relocations"]
            rec, = [r for r in rels if "7recover17h" in r["symbol"]]
            off = rec["offset"]
            require((rec["kind"], rec["addend"], body[off-1]) == (4, -4, 232), "recover call")
            matches = []
            qualified = []
            for a in by_length[len(body)]:
                candidate = code_at(img, a)
                if not compare(body, candidate, rels)["relocation_qualified"]:
                    continue
                qualified.append(a)
                child = destination(candidate, a, off)
                if img.fde_ends.get(child) != child + 584:
                    continue
                c = code_at(img, child)
                if (c[28] == 232 and destination(c, child, 29) == wrapper
                        and c[80:82] == b"\xff\x15"
                        and img.relative().get(destination(c, child, 82)) == 0x1536a90):
                    matches.append((a, child))
            require(len(matches) == 1, f"typed receiver {name} {matches}")
            a, child = matches[0]
            results[i] = dict(action=name, wrapper=wrapper, child=child, receiver=a,
                              same_size=len(by_length[len(body)]), unmasked_hits=qualified,
                              receiver_sha256=digest(body), call_offset=off)
    require(len(results) == len({r["receiver"] for r in results.values()}) == 20, "typed receivers")
    index = {r["receiver"]: i for i, r in results.items()}
    for slot, dest in img.relative().items():
        if dest in index:
            item = results[index[dest]]
            require("got" not in item, "ambiguous GOT")
            item["got"] = slot
    slots = sorted(row["got"] for row in results.values())
    require(slots == list(range(slots[0], slots[0]+160, 8)), "contiguous receiver GOT")
    return results


def find_table(img, entries):
    require(len(entries) == 92 and all(
        (e["offset"], e["kind"], e["symbol"], e["width"]) == (i*4, 2, ".text.dispatch", 4)
        for i, e in enumerate(entries)), "switch RELA")
    arms = [DISPATCH + e["addend"] - e["offset"] for e in entries]
    require(len(set(arms)) == 92 and all(DISPATCH <= a < END for a in arms), "arm bounds")
    # R_X86_64_PC32 gives S + A - P.  The first arm alone fixes
    # the table VA for a candidate first cell.  Check the other 91 too.
    ro = img.named[".rodata"]
    pos = ro["offset"]
    view = memoryview(img.blob)[pos:pos+ro["size"]]
    candidates = []
    for off in range(0, len(view)-367, 4):
        base = ro["address"] + off
        if int32(view, off) + base == arms[0]:
            candidates.append(base)
    hits = []
    for base in candidates:
        linked = struct.pack("<92i", *(a-base for a in arms))
        start = base-ro["address"]
        if view[start:start+368] == linked:
            hits.append((base, linked))
    require(len(hits) == 1, "ambiguous or missing 92-way switch")
    base, linked = hits[0]
    return base, linked, arms, candidates


def locate_finish(img, by_length, raw, fields):
    ref, = fields
    require("5agent17h" in ref["symbol"] and ref["kind"] == 4 and ref["addend"] == -4,
            "fallback callee")
    path = PACKETS / "RE-010-node115-action-signer-entry"
    source_bytes = bytes.fromhex((path / "rebuilt.hex").read_text())
    records = json.loads((path / "records.json").read_text())
    row, = [r for r in records["records"] if "7signing7recover17h" in r["symbol"]]
    require(records["target_sha256"] == SHA, "agent digest")
    step = row["source_offset"]
    body = source_bytes[step:step+row["end"]-row["start"]]
    require(digest(body) == row["source_body_sha256"], "agent object")
    hits = []
    for start in by_length[len(raw)]:
        target = code_at(img, start)
        if compare(raw, target, fields)["relocation_qualified"]:
            callee = destination(target, start, ref["offset"])
            if (img.fde_ends.get(callee) == callee + len(body)
                    and compare(body, code_at(img, callee), row["relocations"])["relocation_qualified"]):
                hits.append((start, callee))
    require(len(hits) == 1, "unique fallback / Agent edge")
    return hits[0]


def frames(img, obj, locations):
    sec = img.named[".eh_frame"]
    base = sec["address"]
    data = img.blob[sec["offset"]:sec["offset"]+sec["size"]]
    want = {address: role for role, address in locations.items()}
    found = {}
    pos = 0
    while pos + 4 <= len(data):
        size = int32(data, pos)
        if not size:
            break
        require(size >= 4 and pos+size+4 <= len(data), "FDE length")
        start = int32(data, pos + 8) + base + pos + 8
        if start in want and int32(data, pos + 4):
            role = want[start]
            cie_pos = pos + 4 - int32(data, pos + 4)
            cie = frame(data, cie_pos)
            fde = bytearray.fromhex(obj[role]["fde"])
            require(role not in found and cie == bytes.fromhex(obj[role]["cie"])
                    and cie[9:12] == b"zR\0" and fde[16] == 0, "CIE / no LSDA")
            struct.pack_into("<Ii", fde, 4, pos + 4 - cie_pos, start - base - pos - 8)
            require(fde == frame(data, pos), "linked FDE and CFI program")
            found[role] = dict(cie=base+cie_pos, fde=base+pos, fde_sha256=digest(fde))
        pos += size + 4
    require(found.keys() == locations.keys(), "missing unwind record")
    return found


def link(raw, fields, table, finish, routes):
    out = bytearray(raw)
    used = set()
    placed = []
    for field in fields:
        off = field["offset"]
        name = field["symbol"]
        match = re.search(r"route_(\d+)17h", name)
        if match:
            label = int(match[1])
            kind, addr = 9, routes[label]["got"]
        elif name == ".rodata.dispatch":
            label, kind, addr = "table", 2, table
        else:
            require("6finish17h" in name, "unexpected PLT target")
            label, kind, addr = "fallback", 4, finish
        require(label not in used and field["kind"] == kind and field["addend"] == -4
                and field["width"] == 4 and out[off:off+4] == bytes(4), "ELF site")
        used.add(label)
        struct.pack_into("<i", out, off, addr + field["addend"] - DISPATCH - off)
        placed.append(dict(role=label, offset=off, destination=addr))
    require(used == set(routes) | {"table", "fallback"}, "operand coverage")
    return bytes(out), placed


def predict(img, obj):
    by_length = defaultdict(list)
    for va, end in img.fde_ends.items():
        if end <= DISPATCH or va >= END:
            by_length[end-va].append(va)
    blob = bytes.fromhex((PRIOR / "rebuilt.hex").read_text())
    raw, helper = blob[:8648], blob[8648:]
    require(len(helper) == 105 and obj["scenarios"] == 1582
            and obj["source_sha256"] == digest(source().encode()), "rebuild inputs")
    table, cells, arms, first_hits = find_table(img, obj["table"])
    finish, agent = locate_finish(img, by_length, helper, obj["finish"]["fields"])
    routes = typed_links(img, by_length)
    code, operands = link(raw, obj["dispatch"]["fields"], table, finish, routes)
    cfi = frames(img, obj, dict(dispatch=DISPATCH, finish=finish))
    incoming = [a for a, value in img.relative().items() if value == DISPATCH]
    require(len(incoming) == 1, "unique incoming slot")
    detail = dict(start=DISPATCH, end=END, incoming=incoming[0], table=table,
                  table_sha256=digest(cells), first_cell_matches=first_hits, arms=arms,
                  finish=finish, agent=agent, frames=cfi, typed=routes, operands=operands)
    return code, cells, detail


def check(img, obj):
    require(img.exact_fde(DISPATCH) == (DISPATCH, END), "target extent")
    original = img.blob
    pos = img.offset(DISPATCH)
    n = END - DISPATCH
    img.blob = bytearray(original)
    try:
        predictions = []
        for fill in (0, 255):
            img.blob[pos:pos+n] = bytes([fill])*n
            predictions.append(predict(img, obj))
        require(predictions[0] == predictions[1], "dispatcher affected predictions")
    finally:
        img.blob = original
    code, cells, detail = predictions[0]
    native = original[pos:pos+n]
    raw = bytes.fromhex((PRIOR / "rebuilt.hex").read_text())[:n]
    comparison = compare(raw, native, obj["dispatch"]["fields"])
    require(comparison["relocation_qualified"] and code == native, "placed dispatch")
    # Open the old comparison only after prediction, for validation.
    old = json.loads((PRIOR / "records.json").read_text())
    require(old["target_sha256"] == SHA and old["compiler"] == obj["compiler"], "prior target")
    row = old["records"][0]
    require(row["object_sha256"] == obj["object_sha256"]
            and row["replay_sha256"] == obj["replay_sha256"]
            and row["comparison"] == comparison
            and [DISPATCH+d for d in row["arm_offsets"]] == detail["arms"], "prior agreement")
    observed = {r["offset"]: r for r in row["relocations"]}
    for site in detail["operands"]:
        off = site["offset"]
        require(observed[off]["destination"] == site["destination"] ==
                destination(native, DISPATCH, off), "placed binding")
        altered = bytearray(raw)
        struct.pack_into("<i", altered, off, int32(code, off)+1)
        require(compare(altered, native, obj["dispatch"]["fields"])["relocation_qualified"],
                "redirected object still matches outside RELA")
        altered = bytearray(code)
        struct.pack_into("<i", altered, off, int32(code, off)+1)
        require(altered != native, "redirect accepted")
    # Wrong typed calls can share complete fixed-byte layouts.
    keys = list(detail["typed"])
    for j, index in enumerate(keys):
        other = keys[(j+1) % len(keys)]
        routes = dict(detail["typed"])
        routes[index] = routes[other]
        wrong, _ = link(raw, obj["dispatch"]["fields"], detail["table"], detail["finish"], routes)
        require(wrong != native, "wrong user type accepted")
    for i in range(92):
        shifted = bytearray(cells)
        shifted[i*4] ^= 1
        at = img.offset(detail["table"])
        require(original[at:at+368] != shifted, "wrong arm accepted")
    return code, cells, dict(target_sha256=SHA, unplaced=comparison, placed_sha256=digest(code), **detail)


def candidate(code, obj):
    """Keep only the unlinked Rust .text section and the compiler's own RELAs."""
    prefix = HERE.relative_to(ROOT)
    original = json.loads((PRIOR / "records.json").read_text())["records"][0]
    raw = bytes.fromhex((PRIOR / "rebuilt.hex").read_text())[:END-DISPATCH]
    require(original["start"] == DISPATCH and original["end"] == END
            and original["source_offset"] == 0 and original["source_body_sha256"] == digest(raw)
            and original["target_body_sha256"] == digest(code), "dispatch extent and hashes")
    fields = obj["dispatch"]["fields"]
    require(len(fields) == 22 and compare(raw, code, fields) == original["comparison"],
            "dispatch relocation coverage")
    window = dict(id="node115-i3912-payload-link-36c3180", component="action-wire", target="node115",
                  label="Multisig payload signer dispatch, 20 typed receivers",
                  start=DISPATCH, end=END, target_body_sha256=digest(code),
                  source=dict(path=str((PRIOR / "rebuilt.hex").relative_to(ROOT)), encoding="hex",
                              offset=0, length=len(raw), body_sha256=digest(raw)),
                  evidence=str(prefix / "placement.json"),
                  relocations=dict(path=str(prefix / "object.json"), pointer=["dispatch", "fields"]),
                  source_kind="First-party rustc 1.95.0 unlinked ELF .text.dispatch with 22 RELAs",
                  boundary_basis="Complete STT_FUNC and exact #115 FDE, all 92 arms")
    return dict(schema_version=1, windows=[window])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--candidate", action="store_true")
    args = ap.parse_args()
    require(not args.write or args.rebuild, "write requires a fresh object")
    img = model.load_image(expected=SHA)
    print("Node #115", SHA)
    obj = rebuild() if args.rebuild else json.loads((HERE / "object.json").read_text())
    print("Rust object", obj["object_sha256"], "rebuilds", 2 if args.rebuild else 0)
    code, cells, report = check(img, obj)
    for filename, data in [("object.json", encode(obj)), ("placement.json", encode(report)),
                           ("dispatch.bin", code), ("table.bin", cells)]:
        if args.write:
            (HERE / filename).write_bytes(data)
        require((HERE / filename).read_bytes() == data, filename)
        print(filename, len(data), digest(data))
    cmp = report["unplaced"]
    print("Unplaced", cmp["raw_equal_bytes"], "raw,", cmp["non_relocation_bytes"], "fixed")
    print(f"0x{report['incoming']:x} -> 0x{DISPATCH:x} -> 0x{report['finish']:x} -> 0x{report['agent']:x}")
    print("20 typed receivers by object, wrapper and GOT. 00/ff holdouts agree.")
    print("Placed", len(code), "code bytes,", len(cells), "switch bytes. CIE and both FDEs reproduced.")
    print("Rejected 22 operand shifts, 20 typed redirects, 92 wrong cells")
    if args.candidate:
        (ROOT / "work" / "candidate.json").write_bytes(encode(candidate(code, obj)))


if __name__ == "__main__":
    main()
