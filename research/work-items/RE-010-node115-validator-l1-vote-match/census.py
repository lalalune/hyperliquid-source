"""RE-010 #3924. Rebuild the three #115 validator_l1_vote entry functions."""
import argparse
import io
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = HERE.with_name("RE-010-node115-validator-l1-vote-entry")
CASES = HERE.with_name("RE-010-node115-validator-l1-vote-behaviour") / "cases.tsv"
sys.path[:0] = [str(BASE), str(ROOT / "tools")]
import verify as prior
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require

WINDOW_PREFIX = "node115-fp-ad-validator-l1-vote-entry-"
TABLES = {"central": 0x5f7a1c, "timed": 0x919ce8, "recording": 0x919d20}
# Section references in the relocatable object, before placement.
RO = ".rodata._ZN5probe17validator_l1_vote"
CLONE = ".text._ZN53_$LT$probe..Outcome$u20$as$u20$core..clone..Clone$GT$5clone"
APPLY = ".text._ZN5probe5apply"
FAIL = "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error"
ALLOC = "_rjem_malloc"
SYMBOLS = [RO, RO, "memcpy", "check_token", ALLOC, "memcpy", CLONE,
           ALLOC, "memcpy", ALLOC, "memcpy", ALLOC, "memcpy", APPLY, FAIL]
SLOTS = {"memcpy": prior.IMPORT_SLOT, "check_token": 0x64e4e58,
         ALLOC: 0x64df480, FAIL: 0x64df498}


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    code, evidence = rel + "/bodies.bin", rel + "/census.json"
    windows = []
    for index, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="action-dispatch", target="node115",
            label=f"ValidatorL1Vote {row['role']} entry, arm 21 ({start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Full #115 FDE, both dispatch routes, Rust FUNC, two jump tables and CFI",
            source_kind="first-party clean-room rebuild", evidence=evidence,
            source=dict(path=code, offset=0, encoding="binary", body_sha256=row["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", index, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def section_relas(obj, section):
    sec = obj.get_section(section)
    rel = obj.get_section_by_name(".rela" + sec.name)
    require(rel["sh_info"] == section and rel.is_RELA(), "relocation section")
    syms = obj.get_section(rel["sh_link"])
    for r in rel.iter_relocations():
        symbol = syms.get_symbol(r["r_info_sym"])
        require(symbol["st_value"] == 0, "symbol offset")
        name = symbol.name
        if symbol["st_info"]["type"] == "STT_SECTION":
            name = obj.get_section(symbol["st_shndx"]).name
        else:
            require(symbol["st_shndx"] == "SHN_UNDEF", "external symbol")
        yield r["r_offset"], r["r_info_type"], r["r_addend"], name


def inspect_object(obj, symbol):
    idx = symbol["st_shndx"]
    sec = obj.get_section(idx)
    body = sec.data()
    require((symbol["st_value"], symbol["st_size"], len(body)) == (0, prior.SIZE, prior.SIZE),
            "complete Rust function")
    fields = []
    for (off, kind, add, name), expected in zip(section_relas(obj, idx), SYMBOLS, strict=True):
        symbol_name = re.sub(r"17h[0-9a-f]{16}E$", "", name)
        require(symbol_name == expected, f"unexpected relocation {off:#x}: {name}")
        want = 2 if expected == RO else 4 if expected in (CLONE, APPLY) else 9
        require(kind == want and add == (24 if len(fields) == 1 else -4)
                and body[off:off + 4] == bytes(4), "text relocation")
        fields.append(dict(offset=off, width=4, kind=kind, addend=add, symbol=symbol_name))
    # The second switch uses the same section with an additional 28-byte bias.
    ro = ".rodata." + symbol.name
    require(obj.get_section_by_name(ro).data() == bytes(56), "table extent")
    entries = []
    for i, (off, kind, add, name) in enumerate(section_relas(obj, obj.get_section_index(ro))):
        require((off, kind, name) == (4*i, 2, sec.name), "table relocation")
        entries.append(add - off % 28)
    require(entries == prior.TABLES[0] + prior.TABLES[1], "compiled table arms")
    frame = unwind.Object(obj.stream.getvalue()).frame(idx, 0)
    return body, fields, entries, frame


def build(deps):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        Path(folder, "l1vote.rs").write_bytes((HERE / "l1vote.rs").read_bytes())
        subprocess.run(["rustc", "+1.95.0", *deps, "l1vote.rs", *prior.FLAGS], cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in sorted(Path(folder).glob("probe.probe.*.rcgu.o"))]
        (obj, sym), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                       if s["st_info"]["type"] == "STT_FUNC" and re.fullmatch(prior.SYMBOL, s.name)]
        return inspect_object(obj, sym)


def validate_import(elf):
    section = elf.get_section_by_name(".rela.dyn")
    matches = [(info, add) for addr, info, add in struct.iter_unpack("<QQq", section.data())
               if addr == prior.IMPORT_SLOT]
    (info, add), = matches
    name = elf.get_section(section["sh_link"]).get_symbol(info >> 32).name
    require((info & 0xffffffff, add, name) == (6, 0, "memcpy"), "memcpy GLOB_DAT")


def operands(role, fields, target):
    start, clone, apply, *_ = prior.PATHS[role]
    destinations = {**SLOTS, CLONE: clone, APPLY: apply}
    values = []
    refs = [ins for ins in prior.MD.disasm(target, start)
            if ins.mnemonic == "call" or "rip" in ins.op_str]
    for ins, field in zip(refs, fields, strict=True):
        direct = field["kind"] == 4
        offset = ins.imm_offset if direct else ins.disp_offset
        size = ins.imm_size if direct else ins.disp_size
        require(ins.mnemonic == ("lea" if field["kind"] == 2 else "call")
                and size == 4 and offset + 4 == ins.size
                and ins.address + offset == start + field["offset"], "operand location")
        value = ins.operands[0].imm if direct else ins.address + ins.size + ins.disp
        expected = TABLES[role] + field["addend"] + 4 if field["symbol"] == RO else destinations[field["symbol"]]
        require(value == expected, "operand destination")
        values.append(value)
    return values


def check(role, built, target, tables, frame, values):
    body, fields, entries, compiled = built
    start = prior.PATHS[role][0]
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"] and metrics["non_relocation_bytes"] == 1011, "text")
    for field, expected in zip(fields, values, strict=True):
        off = field["offset"]
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == expected, "displacement")
    for i, delta in enumerate(struct.unpack("<14i", tables)):
        base = TABLES[role] + 28 * (i // 7)
        require(base + delta == start + entries[i], "table destination")
    require(unwind.cause(compiled, frame) == "equal" and frame["lsda"] is None
            and frame["personality"] is None, "unwind")
    return metrics


def controls(role, built, target, tables, frame, values):
    def flip(blob, i):
        return blob[:i] + bytes([blob[i] ^ 1]) + blob[i+1:]

    cases = [(flip(target, i), tables, frame) for i in range(len(target))]
    cases.extend((target, flip(tables, i), frame) for i in range(len(tables)))
    for name in ("cie", "cfa"):
        cases.append((target, tables, dict(frame, **{name: flip(frame[name], 5)})))
    for args in cases:
        try:
            check(role, built, *args, values)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    return len(cases)


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == prior.SHA, "node digest")
    elf = ELFFile(io.BytesIO(image.data))
    print(HERE.name, prior.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    validate_import(elf)
    deps = prior.dependencies()
    built = build(deps)
    require(built == build(deps), "repeat build")
    body, fields, entries, compiled = built
    old, old_fields = prior.build(deps, (BASE / "l1vote.rs").read_text())
    require(old_fields == [(f["offset"], f["kind"], f["addend"], f["symbol"]) for f in fields],
            "baseline relocation shape")
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        unit = Path(folder) / "cases"
        subprocess.run(["rustc", "+1.95.0", *deps, "l1vote.rs", "--test", "--edition=2021",
                        "-O", "-o", unit], cwd=HERE, check=True)
        subprocess.run([unit, "--test-threads=1"], check=True, stdout=subprocess.PIPE)
    print("Rust fixture test passed (62 interpreted cases)")
    records = []
    for role, path in prior.PATHS.items():
        start = path[0]
        target = prior.observe(image, elf, role, *path)
        section, tables = prior.rodata(elf, image.data, TABLES[role], 56)
        require(section == ".rodata", "tables")
        values = operands(role, fields, target)
        frame = image.frame(start)
        print("unwind", unwind.cause(compiled, frame))
        metrics = check(role, built, target, tables, frame, values)
        baseline = compare(old, target, fields)
        require(baseline["non_relocation_difference_offsets"] == prior.RESIDUAL, "baseline")
        rejected = controls(role, built, target, tables, frame, values)
        print("raw", metrics["raw_equal_bytes"], "/ 1071, outside relocations 1011 / 1011,",
              "residual 18 -> 0, rejected", rejected, "corruptions")
        records.append(dict(
            role=role, start=start, end=start+len(body), source_offset=0, fde=frame["fde"],
            target_hex=target.hex(), target_body_sha256=digest(target), source_body_sha256=digest(body),
            relocations=fields, destinations=values, table_base=TABLES[role], table_hex=tables.hex(),
            direct_site=path[3][3], wrapper_site=path[4][4], cie=frame["cie"].hex(),
            cfa=frame["cfa"].hex(), lsda=None, personality=None, comparison=metrics,
            prior_comparison=baseline, rejected=rejected))
    sources = [HERE / "l1vote.rs", HERE / "cases.rs", CASES, BASE / "l1vote.rs", BASE / "verify.py",
               prior.HARNESS / "Cargo.lock"]
    doc = dict(node_sha256=prior.SHA, flags=prior.FLAGS,
               inputs={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in sources},
               slots={hex(k): v for k, v in prior.SLOTS.items()}, memcpy=prior.IMPORT_SLOT,
               prior_body_hex=old.hex(), table_offsets=entries, records=records)
    binary, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        binary.write_bytes(body)
        census.write_text(json.dumps(doc, indent=2) + "\n")
    require(binary.read_bytes() == body and json.loads(census.read_bytes()) == doc, "stored evidence")
    print("Verified three full #115 entries and both dispatch routes per copy.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
