"""Rebuild alloc ring searches, bind their #115 callers and compare complete .text FDEs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = HERE.parent
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from elf_index import sections
from fde_extents import fde_extents
from freeze_snapshot_115 import read_va

CENSUS = ITEMS / "RE-012-node115-wave20-fp-base-node-forks-census/census.py"
LINKED = ITEMS / "RE-001-node115-l1map-linked-operands/operands.tsv"
# The call instruction, following size test and monomorphized search method.
ENTRY = {
    0x2dbaf90: (0x2dbb0ee, 0x2dbb0fc, "scalar16"),
    0x2db67b0: (0x2db690e, 0x2db691c, "scalar16"),
    0x4dc2d80: (0x4dc2f01, 0x4dc2f0f, "bytes20"),
    0x4dc6910: (0x4dc6a58, 0x4dc6a66, "scalar32"),
    0x4dc14b0: (0x4dc160e, 0x4dc161c, "scalar16"),
}
FLAGS = ["--edition=2024", "--crate-type=lib", "--crate-name=map_search", "--emit=obj",
         "-C", "opt-level=3", "-C", "overflow-checks=on", "-C", "relocation-model=pie",
         "-C", "lto=off", "-C", "codegen-units=1"]


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def signed_disp(data, position):
    return struct.unpack_from("<i", data, position)[0]


def frame_record(raw, offset):
    size, = struct.unpack_from("<I", raw, offset)
    body = raw[offset:offset + 4 + size]
    require(len(body) == size + 4, "truncated frame record")
    return body


def build_methods(census, out):
    obj = out / "method.o"
    subprocess.run(["rustc", "+1.95.0", *FLAGS, str((HERE / "search.rs").relative_to(ROOT)),
                    "-o", obj], cwd=ROOT, check=True)
    raw = obj.read_bytes()
    methods = {".text." + name: (body, rels) for name, body, rels in census["object_functions"](raw)}
    metadata, = json.loads(subprocess.check_output(
        ["llvm-readobj", "--elf-output-style=JSON", "--relocations", "--expand-relocs", obj]))
    secs = sections(raw)
    refs = {secs[rel["SectionIndex"]]["name"].removeprefix(".rela"):
            [r["Relocation"] for r in rel["Relocs"]] for rel in metadata["Relocations"]}
    frame, = (s for s in secs if s["name"] == ".eh_frame")
    unwind = raw[frame["offset"]:frame["offset"] + frame["size"]]
    result = {}
    for role in ("scalar16", "scalar32", "bytes20"):
        wrapper, = (name for name in methods if name.startswith(".text._ZN10map_search") and role in name)
        ref, = refs[wrapper]
        section = ref["Symbol"]["Name"]
        require("binary_search_by" in section and ".text._ZN5alloc" in section and
                ref["Type"]["Name"] == "R_X86_64_PC32", "source method pointer")
        body, masks = methods[section]
        imports = refs.get(section, [])
        require(len(imports) == len(masks) == (5 if role == "bytes20" else 0), "method relocs")
        for r, mask in zip(imports, masks):
            require(r["Symbol"]["Name"] == "memcmp" and r["Type"]["Value"] == mask["kind"] == 9
                    and r["Offset"] == mask["offset"] and mask["addend"] == -4, "source memcmp field")
        frame_ref, = (r for r in refs[".eh_frame"] if r["Symbol"]["Name"] == section)
        require(frame_ref["Type"]["Value"] == 2 and frame_ref["Addend"] == 0, "source FDE start")
        offset = frame_ref["Offset"] - 8
        fde = frame_record(unwind, offset)
        cie = frame_record(unwind, offset + 4 - struct.unpack_from("<I", fde, 4)[0])
        require(struct.unpack_from("<I", fde, 12)[0] == len(body), "source FDE size")
        result[role] = (section, body, masks, fde, cie)
    controls = {}
    for name in ("inline16", "inline32"):
        symbol, = (s for s in methods if s.startswith(".text._ZN10map_search") and name in s)
        body, masks = methods[symbol]
        require(not masks and len(body) != len(result[name.replace("inline", "scalar")][1]),
                "ordinary wrapper extent counterexample")
        controls[name] = dict(bytes=len(body), body_sha256=digest(body))
    return result, controls


def call_target(image, call):
    opcode = read_va(image, call, 5)
    require(opcode[0] == 0xe8, "expected direct call")
    return call + 5 + signed_disp(opcode, 1)


def callers(image, extents):
    edges = []
    with LINKED.open() as fp:
        prior = list(csv.DictReader(fp, delimiter="\t"))
    for entry, (call, gate, role) in sorted(ENTRY.items()):
        row, = (r for r in prior if r["linked_target"] == hex(entry) and "5entry" in r["source_symbol"])
        root = int(row["root"], 16)
        insert_call = int(row["field"], 16) - 1
        require(root <= insert_call < extents[root]["end"] - 4 and call_target(image, insert_call) == entry,
                "insert/entry edge")
        target = call_target(image, call)
        require(entry <= call < gate < extents[entry]["end"] - 5 and target in extents, "entry/search edge")
        require(gate == call + 14 and read_va(image, call + 5, 5) == bytes.fromhex("4885c00f84") and
                read_va(image, gate, 7) == bytes.fromhex("49837f183f0f86"), "match and length gates")
        found = gate + signed_disp(read_va(image, call + 10, 4), 0)
        small = gate + 11 + signed_disp(read_va(image, gate + 7, 4), 0)
        require(found == small and gate < found < extents[entry]["end"], "common compact-entry branch")
        edges.append(dict(insert=hex(root), insert_call=hex(insert_call), entry=hex(entry),
                          entry_end=hex(extents[entry]["end"]), search_call=hex(call), search=hex(target),
                          length_test=hex(gate), compact_entry_branch=hex(found), role=role))
    return edges


def imported_slot(image, secs):
    sec = {s["name"]: s for s in secs}
    def section_bytes(name):
        record = sec[name]
        return image[record["offset"]:record["offset"] + record["size"]]
    relocs = section_bytes(".rela.dyn")
    symbols = section_bytes(".dynsym")
    strings = section_bytes(".dynstr")
    slots = []
    for slot, info, addend in struct.iter_unpack("<QQq", relocs):
        if info & 0xffffffff != 6 or addend != 0:
            continue
        start, = struct.unpack_from("<I", symbols, (info >> 32) * 24)
        if strings[start:strings.index(0, start)] == b"memcmp":
            slots.append(slot)
    slot, = slots
    return slot


def slot_bindings(raw, va, masks):
    return [va + m["offset"] + 4 + signed_disp(raw, m["offset"]) for m in masks]


def generate():
    census = runpy.run_path(str(CENSUS))
    image, secs, text = census["load_target"]()
    _, fdes, _ = fde_extents(image)
    extents = {f["start"]: f for f in fdes if f["section"] == ".text"}
    edges = callers(image, extents)
    slot = imported_slot(image, secs)
    with tempfile.TemporaryDirectory() as tmp:
        methods, wrappers = build_methods(census, Path(tmp))
    def native_record(address):
        length = struct.unpack("<I", read_va(image, address, 4))[0]
        return read_va(image, address, length + 4)

    sources = []
    findings = []
    archive = bytearray()
    for role, (section, body, masks, source_fde, source_cie) in methods.items():
        offset = len(archive)
        archive.extend(body)
        sources.append(dict(role=role, symbol=section.removeprefix(".text."), body_sha256=digest(body),
                            offset=offset, bytes=len(body), relocations=masks,
                            source_fde=source_fde.hex(), source_cie=source_cie.hex()))
        selected = {int(e["search"], 16) for e in edges if e["role"] == role}
        for va, frame in sorted(extents.items()):
            if frame["end"] - va != len(body):
                continue
            off = text["offset"] + va - text["address"]
            target = image[off:off + len(body)]
            comparison = compare(body, target, masks)
            if not comparison["relocation_qualified"]:
                continue
            bindings = slot_bindings(target, va, masks)
            if any(address != slot for address in bindings):
                require(va not in selected, "selected search calls another import")
                continue
            target_fde = native_record(frame["fde"])
            target_cie = native_record(frame["cie"])
            findings.append(dict(role=role, start=va, end=frame["end"], referenced_here=va in selected,
                                 body_sha256=digest(target), fde_va=hex(frame["fde"]), fde=target_fde.hex(),
                                 cie_va=hex(frame["cie"]), cie=target_cie.hex(),
                                 cie_equal=target_cie == source_cie,
                                 source_fde_extra_nops=(len(source_fde) - len(target_fde)
                                     if len(source_fde) >= len(target_fde) and
                                     source_fde[12:len(target_fde)] == target_fde[12:] and
                                     not any(source_fde[len(target_fde):]) else None),
                                 fde_equal_except_pointers=source_fde[:4] == target_fde[:4] and
                                 source_fde[12:] == target_fde[12:], comparison=comparison,
                                 linked_slots=[hex(s) for s in bindings]))
        require(selected and selected == {r["start"] for r in findings if r["role"] == role and
                                          r["referenced_here"]}, "missing selected callee")
        target = read_va(image, min(selected), len(body))
        changed = bytes([body[0] ^ 1]) + body[1:]
        require(not compare(changed, target, masks)["relocation_qualified"], "unmasked opcode control")
        rollover = read_va(image, min(selected) + 1, len(body))
        require(not compare(body, rollover, masks)["relocation_qualified"], "shifted start control")
    addr, = (r for r in findings if r["role"] == "bytes20" and r["referenced_here"])
    _, body, masks, _, _ = methods["bytes20"]
    raw = bytearray(read_va(image, addr["start"], len(body)))
    raw[masks[0]["offset"]] ^= 1
    require(compare(body, raw, masks)["relocation_qualified"] and
            slot_bindings(raw, addr["start"], masks)[0] != slot, "wrong linked import passes masked body only")
    return dict(target_sha256=digest(image), compiler_flags=FLAGS,
                rustc=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).splitlines(),
                harness_sha256=digest((HERE / "search.rs").read_bytes()), inline_controls=wrappers,
                memcmp_glob_dat=hex(slot), insert_edges=edges, source_methods=sources,
                matches=findings, controls=["one source opcode changed in each method", "each native entry shifted one byte",
                                            "modified masked memcmp displacement resolves to the wrong slot"]), archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    report, archive = generate()
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "comparisons.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (args.output / "bodies.bin").write_bytes(archive)
    print(f'{len(report["insert_edges"])} insert paths; {len(report["matches"])} complete method matches')
