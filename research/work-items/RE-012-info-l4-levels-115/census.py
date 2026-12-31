"""RE-012 #3921. A single L4 side collector with two renderer bindings."""
import argparse
import io
import json
from pathlib import Path
import runpy
import struct

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PREV = HERE.parent / "RE-012-info-collector-order-115"
old = runpy.run_path(str(PREV / "verify.py"))
prior, require, place = (old[k] for k in ("prior", "require", "place"))
q = prior["q"]
sha = q["sha"]
WINDOW_PREFIX = "node115-info-l4-levels-"
TARGETS = [(0x22EF4C0, 0x23DB9B0, 0x23DCD80, 0x23DCDA9, 0x23DCDC8),
           (0x22EF790, 0x23DBE90, 0x23DC4E0, 0x23DC509, 0x23DC52B)]


def plan(renderer):
    return [old["copy"], ("9tree_next", 4, 0x2389AF0), ("6render", 4, renderer),
            ("8grow_one", 9, 0x64E4F68), ("ptr38drop_in_place", 4, 0x230AF10), old["panic"],
            ("ptr138drop_in_place", 4, 0x2314E30), old["resume"], old["panic"]]


def census(build):
    node = q["Image"](q["NODE"])
    elf = ELFFile(io.BytesIO(node.data))
    dyn = elf.get_section_by_name(".rela.dyn").data()
    expected = {0x64E4F68: 0x59623F0, 0x64DF4C0: 0x1680CAB, 0x64EFA28: 0x5CAD7B0}
    slots = sorted((a, k, v) for a, k, v in struct.iter_unpack("<QQq", dyn) if a in expected)
    require(slots == sorted((a, 8, v) for a, v in expected.items()), "slots")
    obj, sec = old["side"](build/"main")
    raw = sec.data()
    require(len(raw) == 720, "complete symbol")
    prev = json.loads((PREV/"gaps.json").read_text())
    require(prev["sha256"] == q["SHA"], "prior target")
    control = {}
    for mode, changes in [("fusion", [73, 74, 76, 77, 78, 79, 80, 81, 82]), ("tag", [0x1ea])]:
        other = old["side"](build/mode)[1].data()
        require([i for i, (a, b) in enumerate(zip(raw, other, strict=True)) if a != b] == changes, mode)
        if mode == "fusion":
            require(all(r["raw"] == other.hex() for r in prev["unmatched"][:2]), "earlier residual")
        else:
            require((raw[0x1ea], other[0x1ea]) == (2, 3), "slot tag")
        control[mode] = dict(sha256=sha(other), changes=changes)
    records = []
    spans = sorted(a for a, frames in node.frames.items() if len(frames) == 1 and frames[0]["end"]-a == 720)
    for va, renderer, caller, first, second in TARGETS:
        record = prior["base"]["compare"](node, obj, sec, va, (720, sec.name, plan(renderer)))
        frame = prior["dex"]["exact_frame"](node, obj, sec, va)
        fields = record.pop("fields")
        mask = {f["offset"]+j for f in fields for j in range(4)}
        require(len(mask) == 36 and fields[2]["offset"] == 0x221, "fields")
        operands = {}
        for i in node.instructions(va):
            if "rip" in i.op_str:
                operands[i.address-va+i.disp_offset] = i.address+i.size+i.disp
            elif i.mnemonic == "call" and i.imm_size == 4:
                operands[i.address-va+i.imm_offset] = i.operands[0].imm
        require(operands == {f["offset"]: int(f["dest"], 16) for f in fields}, "operands")
        calls = [i.address for i in node.instructions(caller) if i.mnemonic == "call" and i.op_str == hex(va)]
        require(calls == [first, second], "L4 caller")
        matches = [a for a in spans if all(i in mask or x == y for i, (x, y) in
                                           enumerate(zip(raw, node.code(a), strict=True)))]
        require(matches == [t[0] for t in TARGETS], "unexpected masked twin")
        wrong = fields.copy()
        wrong[2] = dict(fields[2], dest=hex(next(t[1] for t in TARGETS if t[0] != va)))
        require(place(va, raw, wrong) != node.code(va), "swapped renderer")
        for at in set(range(720))-mask:
            bad = bytearray(raw)
            bad[at] ^= 1
            require(place(va, bad, fields) != node.code(va), "opcode mutation")
        record.update(start=va, end=va+720, relocations=fields, source_offset=0,
                      source_body_sha256=record.pop("raw_sha256"), exceptions=frame, caller=caller, calls=calls)
        records.append(record)
    print(len(spans), "candidates, two matches, 684 non-field flips and 9 shifts plus renderer swap rejected each")
    sources = [PREV/f for f in ("levels.rs", "verify.py", "gaps.json")]
    sources += [HERE.parent/"RE-006-i3915-perp-rows/row.rs"]
    sources += [Path(m["__file__"]).resolve() for m in (prior, prior["base"], prior["dex"],
                                                       prior["base"]["timing"], q)]
    report = dict(target_sha256=q["SHA"], records=records, slots=slots, bindings=prior["base"]["bindings"](node),
                  candidates=spans, matches=matches, controls=control,
                  inputs={str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in sources})
    return (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(), raw


def build_delta(records, bodies_sha, census_sha):
    path = HERE.relative_to(ROOT).as_posix()
    source, evidence = path+"/bodies.bin", path+"/census.json"
    windows = []
    for i, ((va, renderer, *_), record) in enumerate(zip(TARGETS, records, strict=True)):
        require(record["start"] == va and record["source_body_sha256"] == bodies_sha, "registration")
        windows.append(dict(id=WINDOW_PREFIX+format(va, "x"), component="info-api", target="node115",
                            start=va, end=va+720, evidence=evidence, target_body_sha256=record["target_sha256"],
                            label=f"L4 side collector using renderer {renderer:#x} (shared Rust body)",
                            source_kind="Independent Rust L4 level and slot traversal",
                            boundary_basis="Complete #115 FDE, two calls, rustc STT_FUNC, CIE and LSDA",
                            source=dict(path=source, encoding="binary", offset=0, body_sha256=bodies_sha),
                            relocations=dict(path=evidence, pointer=["records", i, "relocations"])))
    return dict(windows=windows, evidence_sha256={source: bodies_sha, evidence: census_sha})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for name, data in zip(("census.json", "bodies.bin"), census(args.build), strict=True):
        if args.write:
            (HERE/name).write_bytes(data)
        require((HERE/name).read_bytes() == data, "drift in "+name)
        print(name, sha(data))
