#!/usr/bin/env python3
"""Build both node #115 ABCI end-of-block selectors and bind every external operand."""

import argparse
import csv
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE / "probe"
SHARD = ROOT / "research/byte-windows/abci-end-root.json"

# Reuse the static reader from the selected thread's own comparison.
SPEC = importlib.util.spec_from_file_location(
    "thread_evidence", HERE.parent / "RE-009-node115-abci-maintenance-thread/record.py"
)
thread = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(thread)
from byte_progress import compare, require
from fde_extents import uleb

sha = thread.sha
STARTS = (0x5A07EC0, 0x5A08720)
CALLERS = {
    STARTS[0]: {0x5A04E40: 0x5A05FC9, 0x5A08F80: 0x5A0901F},
    STARTS[1]: {0x5A06600: 0x5A077E1, 0x5A6BFB0: 0x5A6C16A},
}
# Source role at each non-GOT code address. Three direct calls differ by specialization.
DIRECT = {
    0x548DAD0: "8end_root3raw17h", 0x548D8C0: "8end_root3raw17h",
    0x5485A60: "8end_root4save17h", 0x5485F80: "8end_root4save17h",
    0x56141F0: "15spawn_unchecked17h", 0x56150D0: "15spawn_unchecked17h",
    0x5A03FA0: "7add_raw17h", 0x5A046F0: "8add_link17h",
    0x452AAB0: "11link_digest17h", 0x5942B40: "5visor17h",
    0x37BE6F0: "6StringNtNt", 0x46DD7F0: "RF$T$u20$as$u20$core..fmt..Display",
    0x59DBFB0: "end_root..Directory$u20$as$u20$core..fmt..Display",
    0x5A4B8F0: "drop_in_place$LT$std..io..error..Error",
    0x5A4F110: "drop_in_place$LT$end_root..Payload",
}
# Fixed destination and symbol token. Arc monomorphizations are checked below by
# following relocations in independent consumers of the database and thread types.
GOT = {
    0x64E0990: (0x1629690, "now"), 0x64E0F58: (0x1567AD0, "hour"),
    0x64E0918: (0x64F06C0, "STATIC_CONFIG"), 0x64DF6E8: (0x141E3A0, "12format_inner"),
    0x64E0AB8: (0x1629FB0, "local"), 0x64E0AA0: (0x16290D0, "plus_days"),
    0x64E0B68: (0x150CE90, "up..Day$u20$as$u20$core..fmt..Display"),
    0x64DF4A0: (0x635DE30, "_rjem_sdallocx"), 0x64E1220: (0x1563FC0, "cleanup"),
    0x64E6EC8: (0x457C3F0, "9drop_slow"), 0x64DFE58: (0x5C98B40, "6thread5Inner"),
    0x64DFE60: (0x5BC2A80, "9drop_slow"), 0x64DF730: (0x1680E60, "9panicking5panic"),
    0x64DF9F0: (0x5C87D50, "4Once4call"), 0x64DF770: (0x1680BD0, "13expect_failed"),
    0x64DF6A0: (0x1680C30, "13unwrap_failed"), 0x64DF4C0: (0x1680CAB, "16panic_in_cleanup"),
}
TEXT = {
    0x93A687: b"freeze", 0x458F30: b"periodic",
    0x448B77: b"\xc0\x06/data/\xc0\0", 0x43AA84: b"\xc0\x01/\xc0\0",
    0x929B14: b"assertion failed: freeze_height >= self.locus.context.height()",
    0x465AB7: b"Local time out of range for `NaiveDateTime`",
    0x465A95: b"`NaiveDate - TimeDelta` overflowed",
    0x93A68D: b"failed to spawn thread",
}
NAMES = {0x646E9F0: b"periodic_abci_states", 0x64B7F70: b"visor_abci_state"}
LOCATIONS = {
    0x64B7F80: "abci/engine.rs:316:46", 0x64AA278: "exchange/exchange.rs:607:17",
    0x646EA38: "sync/once.rs:219:20", 0x63FC160: "datetime/mod.rs:579:14",
    0x63FC148: "date/mod.rs:2061:38", 0x64B7F98: "thread/functions.rs:131:29",
}
VTABLES = {
    0x646EA50: {24: (0x38DF5D0, "vtable.shim"), 32: (0x38DB210, "15call_once_force")},
    0x64B8398: {0: (0x5A4B8F0, DIRECT[0x5A4B8F0]), 24: (0x5CA5610, "5Debug3fmt")},
}
BASE = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
        "-Copt-level=3", "-Coverflow-checks=yes"]
UP = ["--crate-type=rlib", "--crate-name=up", "-Ccodegen-units=16"]
APP = ["--crate-type=staticlib", "--crate-name=end_root", "-Ccodegen-units=4",
       "-Clto=thin", "-Crelocation-model=pie", "-Csave-temps"]


def build(folder, source):
    """Return complete, unlinked post-ThinLTO function sections. Never run the archive."""
    folder.mkdir()
    lib = folder / "libup.rlib"
    subprocess.run([*BASE, *UP, "-o", lib, (PROBE / "up.rs").relative_to(ROOT)], cwd=ROOT, check=True)
    subprocess.run([*BASE, "--extern", f"up={lib}", *APP, "--out-dir", folder, source],
                   cwd=ROOT, check=True)
    objects = []
    for pattern in ("end_root.end_root.*.rcgu.o", "end_root.libup.*.rcgu.o"):
        for path in sorted(folder.glob(pattern)):
            obj = thread.read_object(path)
            require(obj.data[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<HH", obj.data, 16) == (1, 62),
                    "expected ELF64 x86-64 relocatable object")
            objects.append(obj)
    units = {unit[1]: unit for unit in thread.functions(objects)}
    # Pair layouts by direct entry calls before looking at the target bytes.
    refs = [field[3].removeprefix(".text.") for field in units["entry"][3]]
    selectors = [units[refs[refs.index(get) + 1]] for get in ("get_a", "get_b")]
    require(len(set(u[1] for u in selectors)) == 2 and
            all("8end_root8selector17h" in u[1] for u in selectors), "selector specializations")
    return objects, units, selectors


def evidence_for_code(target, address):
    data = target.body(address)
    return dict(start=hex(address), bytes=len(data), sha256=sha(data))


def callers(target, start):
    result = []
    for parent, site in CALLERS[start].items():
        body = target.body(parent)
        insn, = [i for i in target.disassemble(parent, body) if i.address == site]
        require(insn.mnemonic == "call" and insn.op_str == hex(start), "wrong selector caller")
        result.append(dict(evidence_for_code(target, parent), call=hex(site)))
    return result


def location(data, path):
    length, line, column = struct.unpack("<QII", data[8:])
    require(len(path) == length and line and column and path.endswith(b".rs"), "bad source location")
    return f'{"/".join(path.decode().split("/")[-2:])}:{line}:{column}'


def constant(target, objects, obj, field, address):
    """Follow each local constant through its ELF relocations, including fat pointers."""
    owner, idx, value = thread.data(objects, obj, *field[3:])
    data = owner.read(idx)[value:]
    section = owner.secs[idx]["name"]
    if address in TEXT:
        raw = TEXT[address]
        require(section.startswith(".rodata") and data[:len(raw)] == target.read(address, len(raw)) == raw,
                f"constant {address:#x}")
        return dict(literal_hex=raw.hex())

    require(section.startswith(".data.rel.ro."), section)
    inner = {pos - value: (kind, add, sym, at, val)
             for pos, kind, add, sym, at, val in thread.fields(owner, idx)}
    if address in VTABLES:
        layout = VTABLES[address]
        size = max(layout) + 8
        require(len(data) == size and data == target.read(address, size) and
                data == struct.pack("<3Q", 0, 8, 8) + bytes(size - 24), "vtable header")
        require(set(inner) == set(layout) == {p for p in range(0, size, 8) if address + p in target.relative},
                "vtable slots")
        methods = []
        for off, (dest, token) in layout.items():
            kind, add, sym, _, val = inner[off]
            require(target.relative[address + off] == dest and token in sym and
                    (kind, add, val) == (1, 0, 0), "vtable method")
            methods.append(dict(evidence_for_code(target, dest), offset=off, source_symbol=thread.stable(sym)))
        return dict(vtable_header=data.hex(), methods=methods)

    require(set(inner) == {0} and inner[0][0] == 1 and address in target.relative, "string pointer")
    _, add, _, at, val = inner[0]
    length = struct.unpack_from("<Q", data, 8)[0]
    path = owner.read(at)[val + add:val + add + length]
    dest = target.relative[address]
    if address in NAMES:
        require(data == target.read(address, 16) and
                path == target.read(dest, length) == NAMES[address], "name and length")
        return dict(pointer=hex(dest), text=path.decode())

    native = target.read(address, 24)
    n = struct.unpack_from("<Q", native, 8)[0]
    native_location = location(native, target.read(dest, n))
    require(native_location == LOCATIONS[address], native_location)
    source_location = location(data, path)
    return dict(pointer=hex(dest), target_location=native_location, source_location=source_location,
                location_suffix_equal=source_location == native_location)


def check_arc_role(units, slot, name):
    token = "6use_db17h" if slot == 0x64E6EC8 else "9use_spawn17h"
    user, = [u for u in units.values() if token in u[1]]
    require(name in {f[3] for f in user[3]}, "different shared Arc drop")


def resolve(target, objects, units, unit, field, va, plt, globs):
    """Resolve both ELF operands. Code body equality is a separate, stronger observation."""
    _, kind, _, name, _, _ = field
    if va in DIRECT:
        require(kind == (2 if va in (0x37BE6F0, 0x46DD7F0, 0x59DBFB0) else 4)
                and DIRECT[va] in name, f"wrong {va:#x} role {name}")
        local = units[name.removeprefix(".text.")]
        return dict(code=evidence_for_code(target, va), source_callee_bytes=len(local[2]),
                    callee_relocation_qualified=thread.qualifies(local[2], target.body(va), local[3]))
    if va in GOT:
        dest, token = GOT[va]
        require(kind == 9 and target.relative.get(va) == dest and token in name, f"GOT {va:#x}")
        if va in (0x64E6EC8, 0x64DFE58, 0x64DFE60):
            check_arc_role(units, va, name)
        if name == "STATIC_CONFIG":
            require(target.section(dest)["name"] == ".data", "config")
            return dict(config_address=hex(dest))
        return dict(code=evidence_for_code(target, dest))
    if va == 0x64DFE50:
        require(kind == 9 and globs[va] == name == "pthread_detach", "detach import")
        return dict(import_name=name)
    if va == 0x63F0A50:
        require(kind == 4 and plt[va] == name == "_Unwind_Resume", "resume import")
        return dict(import_name=name)
    require(kind == 2, "unexpected code or GOT operand")
    return constant(target, objects, unit[0], field, va)


def pc_target(body, base, off):
    return base + off + 4 + struct.unpack_from("<i", body, off)[0]


def links(target, objects, units, unit, start, insns):
    body = target.body(start)
    # Join independent compiler RELA, #115 instruction decode, and earlier disassembly.
    path = HERE.parent / "RE-009-node115-abci-checkpoint-execution/operands.tsv"
    with path.open() as data:
        previous = {int(r["field_offset"]): r for r in csv.DictReader(data, delimiter="\t")
                    if r["start"] == hex(start)}
    decoded = thread.base.operands(insns, start, start + len(body))
    require([f[0] for f in unit[3]] == list(decoded) == list(previous) and len(decoded) == 67,
            "operand coverage")
    plt, globs = thread.imports(target), thread.base.globs(target)
    records = []
    for field in unit[3]:
        off, kind, add, name, *_ = field
        insn, va = decoded[off]
        require(add == -4 and unit[2][off:off + 4] == bytes(4) and va == pc_target(body, start, off),
                "unexpected PC field")
        old = previous[off]
        require((old["instruction"], old["le_disp32"], old["effective_va"], old["resolved_va"]) ==
                (hex(insn.address), body[off:off + 4].hex(), hex(va), hex(target.relative.get(va, va))),
                f"prior operand at {off}")
        binding = resolve(target, objects, units, unit, field, va, plt, globs)
        records.append(dict(offset=off, kind=kind, instruction=hex(insn.address), effective_va=hex(va),
                            source_symbol=thread.stable(name), **binding))
    return records


def call_sites(lsda, insns, start):
    """Read the exact Rust LSDA format emitted here. Verify landing-pad boundaries."""
    require(lsda[:2] == b"\xff\x9b", "LSDA pointer and type encodings")
    displacement, cursor = uleb(lsda, 2, len(lsda))
    require(cursor + displacement == len(lsda) - 4 and lsda[cursor] == 1, "type table and ULEB call sites")
    length, cursor = uleb(lsda, cursor + 1, len(lsda))
    end = cursor + length
    bounds = {i.address - start for i in insns}
    bounds.add(insns[-1].address + insns[-1].size - start)
    sites = []
    while cursor < end:
        begin, cursor = uleb(lsda, cursor, end)
        size, cursor = uleb(lsda, cursor, end)
        landing, cursor = uleb(lsda, cursor, end)
        action, cursor = uleb(lsda, cursor, end)
        require(begin in bounds and begin + size in bounds and landing in bounds and action in (0, 1),
                str((begin, size, landing, action)))
        sites.append([begin, size, landing, action])
    return sites


def unwind(target, unit, start, insns):
    """Check every CFI byte and separately resolve the metadata's relative pointers."""
    obj, symbol, *_ = unit
    row = target.fdes[start]
    eh = obj.section(".eh_frame")
    data = obj.read(eh)
    fields = thread.fields(obj, eh)
    ref, = [p for p, _, _, n, *_ in fields if n == ".text." + symbol]
    fde_pos = ref - 8
    cie_pos = fde_pos + 4 - struct.unpack_from("<I", data, fde_pos + 4)[0]
    fde = data[fde_pos:fde_pos + 228]
    cie = data[cie_pos:cie_pos + 32]
    native_fde = target.read(row["fde"], len(fde))
    native_cie = target.read(row["cie"], len(cie))

    def references(pos, length):
        return [(p - pos, k, a, n, v) for p, k, a, n, _, v in fields if pos <= p < pos + length]

    lsda_section = ".gcc_except_table." + symbol
    require(references(fde_pos, len(fde)) == [
        (8, 2, 0, ".text." + symbol, 0), (17, 2, 0, lsda_section, 0)], "FDE RELA")
    require(references(cie_pos, len(cie)) == [(19, 2, 0, "DW.ref.rust_eh_personality", 0)], "CIE RELA")
    require([r[:4] for r in thread.fields(obj, obj.section(".data.DW.ref.rust_eh_personality"))] ==
            [(0, 1, 0, "rust_eh_personality")], "personality reference")
    require(fde[:4] == native_fde[:4] == struct.pack("<I", 224) and
            fde[12:17] == native_fde[12:17] == struct.pack("<IB", len(unit[2]), 4) and
            fde[21:] == native_fde[21:] and fde[8:12] == fde[17:21] == bytes(4), "FDE instructions")
    require(cie[:19] == native_cie[:19] and cie[:4] == struct.pack("<I", 28) and
            cie[19:23] == bytes(4) and cie[23:] == native_cie[23:] and cie[9:14] == b"zPLR\0",
            "CIE instructions")
    require(row["fde"] + 4 - struct.unpack_from("<I", native_fde, 4)[0] == row["cie"] and
            pc_target(native_fde, row["fde"], 8) - 4 == start and
            pc_target(native_fde, row["fde"], 17) - 4 == row["lsda"], "linked FDE pointers")
    personality = pc_target(native_cie, row["cie"], 19) - 4
    require(personality == 0x64EFA28 and target.relative[personality] == 0x5CAD7B0, "personality")
    idx = obj.section(lsda_section)
    lsda = obj.read(idx)
    require(len(lsda) == 116 and not thread.fields(obj, idx) and
            target.read(row["lsda"], len(lsda)) == lsda, "LSDA mismatch")
    sites = call_sites(lsda, insns, start)
    return dict(fde=hex(row["fde"]), cie=hex(row["cie"]), lsda=hex(row["lsda"]),
                personality_slot=hex(personality), personality=evidence_for_code(target, target.relative[personality]),
                source_fde=fde.hex(), source_cie=cie.hex(), target_fde_sha256=sha(native_fde),
                target_cie_sha256=sha(native_cie), lsda_hex=lsda.hex(), call_sites=sites)


def checks(target, unit, start, rows):
    """A mutated displacement must fail binding even when its masked comparison passes."""
    body = target.body(start)
    source = unit[2]
    bad = bytearray(source)
    bad[0] ^= 1
    require(not compare(bad, body, rows)["relocation_qualified"], "opcode change passed")
    for row in rows:
        off = row["offset"]
        bad = bytearray(body)
        bad[off] ^= 1
        require(compare(source, bad, rows)["relocation_qualified"] and
                pc_target(bad, start, off) != pc_target(body, start, off), "displacement control")
    return len(rows)


def audit(target, compiled):
    objects, units, selectors = compiled
    records = []
    blob = bytearray()
    for start, unit in zip(STARTS, selectors, strict=True):
        obj, name, body, fields = unit
        require(obj.secs[obj.named[name][0]]["name"] == ".text." + name, "wrong source section")
        native = target.body(start)
        insns = target.disassemble(start, native)
        require(len(native) == 2140 and len(insns) == 434, "whole FDE required")
        rows = thread.rows(fields)
        result = compare(body, native, rows)
        require(result["relocation_qualified"], "body mismatch")
        destinations = links(target, objects, units, unit, start, insns)
        metadata = unwind(target, unit, start, insns)
        controls = checks(target, unit, start, rows)
        records.append(dict(start=start, end=start + len(native), target_body_sha256=sha(native),
                            symbol=name, source_offset=len(blob), source_length=len(body), source_body_sha256=sha(body),
                            instructions=len(insns), relocations=rows, comparison=result, links=destinations,
                            unwind=metadata, callers=callers(target, start), changed_displacements=controls))
        blob.extend(body)
        print(hex(start), name, len(native), "bytes,", result["raw_equal_bytes"], "raw equal,",
              result["equal_non_relocation_bytes"], "outside RELA equal,", controls, "destinations,",
              len(metadata["call_sites"]), "LSDA ranges")
    left, right = records
    require(left["source_body_sha256"] != right["source_body_sha256"], "reused source window")
    differences = [(a["offset"], a["effective_va"], b["effective_va"])
                   for a, b in zip(left["links"], right["links"], strict=True)
                   if a["effective_va"] != b["effective_va"]]
    require(differences == [(271, "0x548dad0", "0x548d8c0"), (351, "0x5485a60", "0x5485f80"),
                            (1478, "0x56141f0", "0x56150d0")], "twin destinations")
    return records, bytes(blob)


def controls(folder, target):
    """Compile source-level changes, including one invisible to a relocation mask."""
    original = (PROBE / "end_root.rs").read_text()
    rejected = {}
    for label, changes in {
        "hour": [("hour(&now()) >= 2", "hour(&now()) >= 3")],
        "reused_time": [("if hour(&now())", "let first = now(); if hour(&first)"),
                        ("local(&now(), 0)", "local(&first, 0)")],
        "swapped_history": [("add_raw(&mut engine.history", "add_link(&mut engine.history"),
                            ("add_link(&mut engine.linked", "add_raw(&mut engine.linked")],
    }.items():
        source = original
        for before, after in changes:
            require(source.count(before) == 1, before)
            source = source.replace(before, after)
        source = source.replace('include!("../../RE-009-node115-abci-maintenance-thread/probe/alloc.rs")',
                                f'include!("{thread.PROBE / "alloc.rs"}")')
        mutated = folder / (label + ".rs")
        mutated.write_text(source)
        objects, units, selectors = build(folder / label, mutated)
        outcomes = []
        for start, unit in zip(STARTS, selectors, strict=True):
            native = target.body(start)
            qualified = thread.qualifies(unit[2], native, unit[3])
            details = {}
            if label == "swapped_history":
                roles = {f[0]: f[3] for f in unit[3]}
                require(qualified and "8add_link17h" in roles[294] and "7add_raw17h" in roles[936] and
                        DIRECT[0x5A03FA0] not in roles[294] and DIRECT[0x5A046F0] not in roles[936],
                        "history swap must change bindings only")
                details["history_symbols"] = {str(off): roles[off] for off in (294, 936)}
                for field in unit[3]:
                    if field[0] in (294, 936):
                        va = pc_target(native, start, field[0])
                        try:
                            resolve(target, objects, units, unit, field, va, {}, {})
                        except ValueError as exc:
                            require(f"wrong {va:#x} role" in str(exc), str(exc))
                        else:
                            raise ValueError("swapped history role accepted")
            else:
                require(not qualified, label)
            outcomes.append(dict(start=hex(start), bytes=len(unit[2]), source_sha256=sha(unit[2]),
                                 relocation_qualified=qualified, **details))
        print("rejected", label, "by", "callee roles" if label == "swapped_history" else "body comparison")
        rejected[label] = outcomes
    return rejected


def registry(records):
    path = HERE.relative_to(ROOT).as_posix()
    evidence = f"{path}/compiled.json"
    windows = []
    for index, record in enumerate(records):
        start = record["start"]
        layout = ("compact", "expanded")[index]
        windows.append(dict(
            id=f"node115-fp-abci-end-root-{start:x}", target="node115", component="abci",
            label=f"End-of-block root selector and checkpoint publication, {layout} layout",
            source_kind="rustc 1.95.0 ThinLTO unplaced compiler section",
            start=start, end=record["end"], target_body_sha256=record["target_body_sha256"],
            evidence=evidence, boundary_basis="Complete indexed FDE and STT_FUNC section with call and unwind checks",
            source=dict(path=f"{path}/bodies.bin", encoding="binary", offset=record["source_offset"],
                        length=record["source_length"], body_sha256=record["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", index, "relocations"]),
        ))
    return dict(schema_version=1, windows=windows)


def encode(value):
    return (json.dumps(value, separators=(",", ":"), sort_keys=True) + "\n").encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = thread.Target()
    print("Linux node #115", sha(target.data))
    print("compiler", *BASE)
    print("up", *UP)
    print("end_root", *APP)
    with tempfile.TemporaryDirectory(prefix="end-root-", dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        source = (PROBE / "end_root.rs").relative_to(ROOT)
        records, blob = audit(target, build(folder / "first", source))
        require((records, blob) == audit(target, build(folder / "second", source)), "two-build mismatch")
        print("Two independent builds agree on both bodies, relocations, bindings and unwind records")
        mutants = controls(folder, target)
    data = dict(target_sha256=sha(target.data), compiler=[*BASE], up=UP, end_root=APP,
                records=records, controls=mutants)
    for path, payload in ((HERE / "compiled.json", encode(data)), (HERE / "bodies.bin", blob),
                          (SHARD, encode(registry(records)))):
        if args.write:
            path.write_bytes(payload)
        require(path.read_bytes() == payload, f"stale {path.name}")
        print(sha(payload), path.relative_to(ROOT))


if __name__ == "__main__":
    main()
