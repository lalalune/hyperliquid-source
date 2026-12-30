"""RE-010 #3924. Rebuild CWithdraw and check all three node #115 entry functions."""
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
sys.path[:0] = [str(BASE), str(ROOT / "tools"), str(HERE)]
import verify as prior
import unwind_compare_115 as unwind
from byte_progress import compare, digest, require
from replay import PATHS

WINDOW_PREFIX = "node115-fp-ad-cwithdraw-entry-"
# Direct dispatch and wrapped arm 61, (FDE, call instruction).
ROUTES = {
    "central": [(0x2bdbaa0, 0x2bdc39d), (0x2c16460, 0x2c1677c)],
    "timed": [(0x55f99b0, 0x55fa299), (0x553c1d0, 0x553c7f4)],
    "recording": [(0x55faa80, 0x55fb369), (0x5547b70, 0x5548194)],
}
SLOTS = {0x64e4ea8: 0x4524e40, 0x64df4a0: 0x635de30, 0x64e7ea0: 0x3c3bbd0,
         0x64ebc50: 0x51fc750, 0x64df4c0: 0x1680cab}
DROP = ".text._ZN4core3ptr33drop_in_place$LT$probe..Error$GT$"
COLLECT = ("_ZN98_$LT$alloc..vec..Vec$LT$T$GT$$u20$as$u20$alloc..vec..spec_from_iter.."
           "SpecFromIter$LT$T$C$I$GT$$GT$9from_iter")
CLEANUP = ("_ZN4core3ptr89drop_in_place$LT$core..result..Result$LT$core..convert.."
           "Infallible$C$probe..Error$GT$$GT$")
PANIC = "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup"
UNWIND = "_Unwind_Resume"
FREE = "_rjem_sdallocx"


def build_delta(records, bodies_sha, census_sha):
    rel = HERE.relative_to(ROOT).as_posix()
    code, evidence = rel + "/bodies.bin", rel + "/census.json"
    windows = []
    for index, row in enumerate(records):
        start = row["start"]
        windows.append(dict(
            id=WINDOW_PREFIX + format(start, "x"), component="action-dispatch", target="node115",
            label=f"CWithdraw {row['role']} entry, arm 61 ({start:#x})",
            start=start, end=row["end"], target_body_sha256=row["target_body_sha256"],
            boundary_basis="Full #115 FDE, both callers, Rust FUNC, CIE, unwind program and LSDA",
            source_kind="first-party clean-room rebuild", evidence=evidence,
            source=dict(path=code, offset=row["source_offset"], encoding="binary",
                        body_sha256=row["source_body_sha256"]),
            relocations=dict(path=evidence, pointer=["records", index, "relocations"])))
    return dict(windows=windows, evidence_sha256={code: bodies_sha, evidence: census_sha})


def expected(role):
    _, collector, _, _, drop, location = PATHS[role]
    carry = [(2, "Location", location), (9, "report", 0x64e4ea8)]
    release = (9, FREE, 0x64df4a0)
    resume = (4, UNWIND, 0x63f0a50)
    record = [(9, "record", 0x64ebc50)] if role == "recording" else []
    cleanup = 0x277e390 if role == "central" else 0x50f0280
    return [(4, DROP, drop), (4, COLLECT, collector), *carry, *carry, release, release,
            (9, "queue", 0x64e7ea0), *record, release, resume, (4, CLEANUP, cleanup),
            resume, (9, PANIC, 0x64df4c0)]


def build(deps, recording):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        Path(folder, "withdraw.rs").write_bytes((HERE / "withdraw.rs").read_bytes())
        flags = ["--cfg", "recording"] if recording else []
        subprocess.run(["rustc", "+1.95.0", *deps, "withdraw.rs", *prior.FLAGS, *flags],
                       cwd=folder, check=True)
        objects = [ELFFile(io.BytesIO(p.read_bytes())) for p in Path(folder).glob("probe.probe.*.rcgu.o")]
    (obj, symbol), = [(o, s) for o in objects for s in o.get_section_by_name(".symtab").iter_symbols()
                      if s["st_info"]["type"] == "STT_FUNC"
                      and re.fullmatch(r"_ZN5probe8withdraw17h[0-9a-f]{16}E", s.name)]
    section = symbol["st_shndx"]
    sec = obj.get_section(section)
    body = sec.data()
    size = 1099 if recording else 970
    require((symbol["st_value"], symbol["st_size"], len(body)) == (0, size, size), "complete function")
    reloc = obj.get_section_by_name(".rela" + sec.name)
    require(reloc.is_RELA() and reloc["sh_info"] == section, "RELA section")
    syms = obj.get_section(reloc["sh_link"])
    fields, locations = [], set()
    for r in reloc.iter_relocations():
        s = syms.get_symbol(r["r_info_sym"])
        name = s.name or obj.get_section(s["st_shndx"]).name
        require(s["st_value"] == 0, "symbol value")
        name = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.\d+)?$", "", name)
        if re.fullmatch(r"anon\.[0-9a-f]{32}\.\d+\.llvm\.\d+", name):
            (data_obj, label), = [(o, t) for o in objects
                                  for t in o.get_section_by_name(".symtab").iter_symbols()
                                  if t.name == name and isinstance(t["st_shndx"], int)]
            location = data_obj.get_section(label["st_shndx"]).data()
            require(len(location) == 24 and struct.unpack_from("<Q", location, 8)[0] == len("withdraw.rs"),
                    "source Location")
            locations.add(name)
            name = "Location"
        off = r["r_offset"]
        require(r["r_addend"] == -4 and body[off:off+4] == bytes(4), "field")
        fields.append(dict(offset=off, width=4, kind=r["r_info_type"], addend=-4, symbol=name))
    require(len(locations) == 1, "repeated carry location")
    frame = unwind.Object(obj.stream.getvalue()).frame(section, 0)
    return body, fields, frame


def callers(image, role, start):
    edges = []
    for caller, site in ROUTES[role]:
        insns = prior.decode(image, caller)
        k, = [i for i, op in enumerate(insns) if prior.reaches(op, start)]
        call = insns[k]
        require(call.address == site and call.mnemonic == "call" and call.imm_size == 4, "caller")
        require(insns[k+1].mnemonic == "cmp" and insns[k+1].op_str.endswith(", 0x1a2"),
                "reply test")
        guard = insns[k-10:k]
        require(any(i.mnemonic == "movabs" and i.op_str == "rax, 0xccccccccccccccc" for i in guard)
                and any(i.mnemonic == "jae" for i in guard), "amount limit")
        edges.append(dict(caller=caller, call=site, target=start, result_test=insns[k+1].op_str))
    return edges


def check(role, built, target, frame, slots):
    start = PATHS[role][0]
    body, fields, compiled = built
    metrics = compare(body, target, fields)
    require(metrics["relocation_qualified"], "non-relocation text")
    for f, (kind, name, address) in zip(fields, expected(role), strict=True):
        require((f["kind"], f["symbol"]) == (kind, name), "source symbol or kind")
        off = f["offset"]
        require(start + off + 4 + struct.unpack_from("<i", target, off)[0] == address,
                "linked destination")
        if kind == 9:
            require(slots[address] == hex(SLOTS[address]), "GOT slot")
    require(unwind.cause(compiled, frame) == "equal", "unwind")
    return metrics


def controls(role, built, target, frame, slots):
    def flip(blob, i):
        return blob[:i] + bytes([blob[i] ^ 1]) + blob[i+1:]

    cases = [(flip(target, i), frame, slots) for i in range(len(target))]
    for name in ("cie", "cfa", "lsda"):
        cases.append((target, dict(frame, **{name: flip(frame[name], 5)}), slots))
    for address in {a for kind, _, a in expected(role) if kind == 9}:
        cases.append((target, frame, {**slots, address: "0x0"}))
    for args in cases:
        try:
            check(role, built, *args)
        except ValueError:
            continue
        raise ValueError("accepted corruption")
    return len(cases)


def main(write):
    (ROOT / "work").mkdir(exist_ok=True)
    image = unwind.load_target()
    require(digest(image.data) == prior.SHA, "node #115 digest")
    print(HERE.name, prior.SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(),
          "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    deps = prior.dependencies()
    variants = {v: build(deps, v) for v in (False, True)}
    for v in variants:
        require(variants[v] == build(deps, v), "repeat build")
    slots = {addr: image.slots[addr] for addr in SLOTS}
    bodies = variants[False][0] + variants[True][0]
    records = []
    for role, (start, *_) in PATHS.items():
        built = variants[role == "recording"]
        body, fields, compiled = built
        fde = image.fdes[start]
        require(fde["end"] == start+len(body), "FDE extent")
        target = image.body(start, len(body))
        edges = callers(image, role, start)
        insns = prior.decode(image, start)
        source = list(prior.MD.disasm(body, start))
        require([(i.address, i.size, i.mnemonic) for i in insns] ==
                [(i.address, i.size, i.mnemonic) for i in source], "instruction boundaries")
        operands = [i for i in insns if "rip" in i.op_str or (i.mnemonic == "call" and i.imm_size == 4)]
        for op, f in zip(operands, fields, strict=True):
            offset, size = ((op.imm_offset, op.imm_size) if f["kind"] == 4
                            else (op.disp_offset, op.disp_size))
            require(size == 4 and op.address + offset == start + f["offset"] and offset + 4 == op.size,
                    "instruction field")
        frame = image.frame(start)
        metrics = check(role, built, target, frame, slots)
        rejected = controls(role, built, target, frame, slots)
        print(role, hex(start), "raw", metrics["raw_equal_bytes"], "/", len(body),
              "outside", len(body)-4*len(fields), "differences 0, unwind equal, rejected", rejected)
        records.append(dict(
            role=role, start=start, end=fde["end"], fde=fde["fde"], callers=edges,
            source_offset=970 if role == "recording" else 0, target_hex=target.hex(),
            target_body_sha256=digest(target), source_body_sha256=digest(body), relocations=fields,
            destinations=[a for _, _, a in expected(role)], instructions=len(insns),
            cie=frame["cie"].hex(), cfa=frame["cfa"].hex(), lsda=frame["lsda"].hex(),
            sites=frame["sites"], personality=frame["personality"], comparison=metrics, rejected=rejected))
    inputs = [HERE / s for s in ("withdraw.rs", "cases.rs", "replay.py")]
    inputs.extend([BASE / "verify.py", prior.HARNESS / "Cargo.lock"])
    doc = dict(node_sha256=prior.SHA, flags=prior.FLAGS, recording_flags=["--cfg", "recording"],
               inputs={p.relative_to(ROOT).as_posix(): digest(p.read_bytes()) for p in inputs},
               slots={hex(k): v for k, v in slots.items()}, records=records)
    binary, census = HERE / "bodies.bin", HERE / "census.json"
    if write:
        binary.write_bytes(bodies)
        census.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    require(binary.read_bytes() == bodies and json.loads(census.read_bytes()) == json.loads(json.dumps(doc)),
            "recorded evidence")
    print("Verified both builds, six calls, all three complete entries and unwind records.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    main(parser.parse_args().write)
