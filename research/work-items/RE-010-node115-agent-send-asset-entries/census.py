"""RE-010. Rebuild the three AgentSendAsset handlers of Linux node #115."""
import argparse
import io
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE))
from replay import PATHS, SHA
BASE = HERE.with_name("RE-010-node115-sub-spot-processors")
sys.path.insert(0, str(BASE))
import census as spot
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

WINDOW_PREFIX = "node115-fp-ad-agent-send-asset-entry-"
FLAGS = ["--edition", "2021", "-O", "-Coverflow-checks=y",
         "-Clto=thin", "--emit=obj"]
CALLERS = {
    "central": [(0x2bdbaa0, 0x2bdc02e), (0x2c0fdb0, 0x2c101e1)],
    "timed": [(0x55f99b0, 0x55f9f2a), (0x5516760, 0x5516e91)],
    "recording": [(0x55faa80, 0x55faffa), (0x551b1f0, 0x551b921)],
}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True
HASH = "_ZN8indexmap3map25IndexMap$LT$K$C$V$C$S$GT$4hash"
FIND = "_ZN8indexmap3map4core25IndexMapCore$LT$K$C$V$GT$12get_index_of"
CORE = "_RNvNtCsgEmfK2I1SDS_4core9panicking"
OPERANDS = [
    (4, "_ZN10ad_val_ref5inner5parse"), (9, "memcpy"), (4, HASH), (4, FIND),
    (4, HASH), (4, FIND), (9, "memcpy"), (4, "_ZN10ad_val_ref5inner6submit"),
    (2, "Location"), (9, CORE+"18panic_bounds_check"), (4, "_Unwind_Resume"),
    (9, CORE+"16panic_in_cleanup"),
]


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    code, evidence = rel + "/bodies.bin", rel + "/census.json"
    windows = []
    for index, row in enumerate(records):
        require(row["units"] == 4 and not row["whole_copy"] and
                row["comparison"]["relocation_qualified"] and row["unwind"] == "equal", "unqualified")
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="action-dispatch", target="node115",
            label=f"AgentSendAsset {row['role']} entry, arm 81 ({start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Full #115 FDE, both callers, Rust FUNC, CIE, unwind program and LSDA",
            source_kind="first-party clean-room rebuild", evidence=evidence,
            source=dict(path=code, offset=row["source_offset"], encoding="binary",
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", index, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def build(deps, recording, units, whole=False, tests=False):
    cfg = ["--cfg", "recording"] if recording else []
    if whole:
        cfg.extend(["--cfg", "whole_copy"])
    common = (BASE / "transfer.rs").read_bytes()
    require(digest(common) == "77c349ad7522cd37bdc5a49021468759248b93a1581ddd8f2520ddd5f279248c",
            "shared state and map definitions")
    common = common.split(b"#[repr(C)]\npub struct Action {")[0]
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        folder = Path(tmp)
        (folder / "main.rs").write_bytes(b"#![allow(dead_code,unused_imports)]\n" + common
                                         + (HERE / "agent.rs").read_bytes())
        (folder / "other.rs").write_bytes((spot.HARNESS / "ad_val_ref/src/other.rs").read_bytes())
        for name in ("types.rs", "cases.rs", "owners.tsv"):
            (folder / name).write_bytes((HERE / name).read_bytes())
        command = ["rustc", "+1.95.0", *deps, "main.rs", "--crate-name", "ad_val_ref", *cfg]
        if tests:
            subprocess.run([*command, "--test", "--edition=2021", "-O", "-o", "unit"],
                           cwd=folder, check=True)
            subprocess.run(["./unit"], cwd=folder, check=True)
            return
        subprocess.run([*command, *FLAGS, f"-Ccodegen-units={units}"], cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(folder.glob("ad_val_ref.ad_val_ref.*.rcgu.o"))]
    obj, section = spot.definition(objects, "agent")
    body = section.data()
    rel = obj.get_section_by_name(".rela.text.agent")
    symbol, = obj.get_section_by_name(".symtab").get_symbol_by_name("agent")
    require((symbol["st_info"]["type"], symbol["st_shndx"], symbol["st_size"], len(body))
            == ("STT_FUNC", rel["sh_info"], 1102, 1102), "Rust extent")
    fields = []
    for row, (kind, wanted) in zip(rel.iter_relocations(), OPERANDS, strict=True):
        sym = obj.get_section(rel["sh_link"]).get_symbol(row["r_info_sym"])
        name = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "", sym.name)
        off = row["r_offset"]
        if kind == 2:
            spot.check_location(*spot.definition(objects, sym.name))
            name = "Location"
        require((row["r_info_type"], row["r_addend"], name, body[off:off+4])
                == (kind, -4, wanted, bytes(4)), f"operand {off:#x} {name}")
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=name))
    return body, fields, unwind.Object(obj.stream.getvalue()).frame(rel["sh_info"], 0)


def operands(body, start):
    result = []
    size = 0
    for op in MD.disasm(body, start):
        size += op.size
        if op.mnemonic == "call" and op.imm_size == 4:
            kind, off = 4, op.imm_offset
        elif "rip" in op.op_str:
            kind, off = 2 if op.mnemonic == "lea" else 9, op.disp_offset
            require(op.disp_size == 4, "disp32")
        else:
            continue
        require(off + 4 == op.size, "PC relative field")
        result.append((kind, op.address - start + off))
    require(size == len(body), "decode")
    return result


def validate(body, fields, frame, target, destinations, start, original):
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"], "unexplained bytes")
    for f, va in zip(fields, destinations, strict=True):
        require(spot.destination(target, start, f["offset"]) == va, "destination")
    require(unwind.cause(frame, original) == "equal", "unwind records")


def controls(built, target, destinations, start, original):
    # Every changed byte must fail, including those at the 12 linked fields.
    cases = [(spot.flip(target, i), original) for i in range(len(target))]
    for k in ("cie", "cfa", "lsda"):
        cases.append((target, {**original, k: spot.flip(original[k], 5)}))
    for data, metadata in cases:
        try:
            validate(*built, data, destinations, start, metadata)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    return len(cases)


def assess(image, role, built, units, whole):
    start, parse, submit, _ = PATHS[role]
    body, fields, frame = built
    target = spot.extent(image, start, 1102)
    for callee in (parse, submit, 0x4717440, 0x3ed25b0, 0x1680cbf, 0x1680cab):
        require(callee in image.fdes, "callee FDE")
    for caller, site in CALLERS[role]:
        code = image.body(caller, image.fdes[caller]["end"] - caller)
        calls = [op.address for op in MD.disasm(code, caller) if op.mnemonic == "call"
                 and op.op_str == hex(start)]
        require(calls == [site], "direct or wrapper call")
    want = [parse, 0x64df508, 0x4717440, 0x3ed25b0, 0x4717440, 0x3ed25b0, 0x64df508,
            submit, 0x6493b30, 0x64df620, 0x63f0a50, 0x64df4c0]
    require(operands(body, 0) == [(r["kind"], r["offset"]) for r in fields], "ELF fields")
    aligned, offsets = [], []
    for f, (kind, off), va in zip(fields, operands(target, start), want, strict=True):
        require(f["kind"] == kind and spot.destination(target, start, off) == va, "target operand")
        offsets.append(off)
        if f["offset"] == off:
            aligned.append(f)
    metrics = compare(body, target, aligned)
    cause = unwind.cause(frame, image.frame(start))
    matched = units == 4 and not whole
    rejected = 0
    if matched:
        require(fields == aligned, "moved field")
        validate(*built, target, want, start, image.frame(start))
        rejected = controls(built, target, want, start, image.frame(start))
    else:
        require(not metrics["relocation_qualified"], "negative build now matches")
    print(units, "whole" if whole else "split", role, hex(start), "raw", metrics["raw_equal_bytes"], "of", len(target),
          "aligned", len(aligned), "of", len(fields), "outside",
          metrics["equal_non_relocation_bytes"], "of", metrics["non_relocation_bytes"], "unwind", cause, "rejected", rejected)
    return dict(units=units, whole_copy=whole, role=role, start=start, end=start+len(target),
                source_offset=1102 if role == "recording" else 0, rejected=rejected,
                callers=CALLERS[role], fde=image.fdes[start]["fde"],
                target_body_sha256=digest(target), source_body_sha256=digest(body),
                target_hex=target.hex(), source_hex=body.hex(), relocations=fields,
                target_offsets=offsets, destinations=want, comparison=metrics, unwind=cause,
                frames=[dict(cie=f["cie"].hex(), cfa=f["cfa"].hex(), lsda=f["lsda"].hex(),
                             sites=f["sites"], personality=f["personality"])
                        for f in (frame, image.frame(start))])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    image = unwind.load_target()
    require(digest(image.data) == SHA, "node #115")
    print("node #115 sha256", SHA)
    for slot, va in {**spot.SLOTS, 0x64df4c0: 0x1680cab}.items():
        require(image.slots[slot] == hex(va), "slot binding")
    elf = ELFFile(io.BytesIO(image.data))
    imports = elf.get_section_by_name(".dynsym")
    match, = [rel for rel in elf.get_section_by_name(".rela.dyn").iter_relocations()
              if rel["r_offset"] == 0x64df508]
    require(match["r_info_type"] == 6 and imports.get_symbol(match["r_info_sym"]).name == "memcpy",
            "memcpy import")
    # 0x63f0a50 is a PLT entry. Check its jump and dynamic binding.
    at = image._offset(".plt", 0x63f0a50)
    raw = image.data[at:at+6]
    require(raw[:2] == b"\xff\x25" and spot.destination(raw, 0x63f0a50, 2) == 0x64ee178,
            "unwind PLT")
    jump, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_offset"] == 0x64ee178]
    require(jump["r_info_type"] == 7 and imports.get_symbol(jump["r_info_sym"]).name == "_Unwind_Resume",
            "unwind import")
    at = image._offset(".data.rel.ro", spot.LOCATION)
    path = image._offset(".rodata", spot.SLOTS[spot.LOCATION])
    require(image.data[at:at+24] == bytes(8) + spot.SUFFIX and
            image.data[path:path+len(spot.FILE)] == spot.FILE, "target IndexMap location")
    deps = spot.dependencies()
    negatives = []
    for units, whole in ((16, True), (4, True), (16, False), (4, False)):
        variants = {}
        for recording in (False, True):
            if units == 4 and not whole:
                build(deps, recording, units, tests=True)
            variants[recording] = build(deps, recording, units, whole)
            require(variants[recording] == build(deps, recording, units, whole), "repeat build")
        records = [assess(image, role, variants[role == "recording"], units, whole) for role in PATHS]
        if units != 4 or whole:
            negatives.extend(records)
    inputs = [HERE / name for name in ("agent.rs", "types.rs", "cases.rs", "owners.tsv", "replay.py")]
    inputs.extend([BASE / "transfer.rs", BASE / "census.py", spot.HARNESS / "Cargo.lock",
                   spot.HARNESS / "ad_val_ref/src/other.rs", spot.TICK / "Cargo.lock"])
    doc = dict(sha256=SHA, flags=FLAGS, records=records, controls=negatives,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in inputs})
    binary = variants[False][0] + variants[True][0]
    for name, data in [("census.json", (json.dumps(doc, indent=2) + "\n").encode()),
                       ("bodies.bin", binary)]:
        path = HERE / name
        if args.write:
            path.write_bytes(data)
        require(path.read_bytes() == data, f"{name} differs")


if __name__ == "__main__":
    main()
