#!/usr/bin/env python3
"""Development variants of the 0x24e5f90 rebuild probe (round 2 of the time-boxed attempt; negative result).

Copies probe/ to work/sweep-selection-variants/, substitutes each probe-variants/<name>.rs for src/main.rs
(the vx* variants also use the path crate probe-variants/ext, which holds opaque stand-ins for the dispatcher
and the lookup), builds offline with cargo +1.95.0 under the given codegen-unit counts and compares the
consume_iter instance with the target as verify.py --build does. Writes or checks variants.json.

  python3 -B research/work-items/RE-001-i3914-l1-shared-rebuild-sweep-selection/variants.py [--write]
"""
import difflib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as V  # noqa: E402

VARIANTS = ["v2", "va", "vb", "vc", "ve", "vf", "vg", "vx2", "vxg", "vxf"]
CU_SWEEP = {"v2": [2, 3, 6, 8, 12, 14, 24, 32]}


def build(work, cu):
    tgt = work / ("target-cu%s" % cu)
    env = dict(os.environ, CARGO_TARGET_DIR=str(tgt))
    if cu != "default":
        env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"] = str(cu)
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-q"], cwd=work / "p", env=env,
                   check=True)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    out = dict(consume_iter=None, outlined_closures=[])
    with open(tgt / "release" / "sweep_selection_probe", "rb") as f:
        elf = ELFFile(f)
        text = elf.get_section_by_name(".text")
        for s in elf.get_section_by_name(".symtab").iter_symbols():
            if not s["st_size"] or s["st_info"]["type"] != "STT_FUNC":
                continue
            if "sweep_selection_probe6owners28_" in s.name:
                out["outlined_closures"].append(s["st_size"])
            if "Folder12consume_iter" in s.name:
                off = s["st_value"] - text["sh_addr"]
                body = text.data()[off:off + s["st_size"]]
                out["consume_iter"] = (body, list(md.disasm(body, s["st_value"])))
    return out


def main():
    image = V.load_image(V.ROOT / "artifacts/node/115/hl-node", V.SHA)
    _, tinsns = V.target_facts(image)
    a = V.norm(tinsns)
    work = V.ROOT / "work" / "sweep-selection-variants"
    if (work / "p").exists():
        shutil.rmtree(work / "p")
    shutil.copytree(HERE / "probe", work / "p")
    shutil.copytree(HERE / "probe-variants" / "ext", work / "p" / "ext")
    toml = (work / "p" / "Cargo.toml").read_text()
    (work / "p" / "Cargo.toml").write_text(toml.replace("[dependencies]\n", '[dependencies]\next = { path = "ext" }\n'))
    rows = []
    for name in VARIANTS:
        shutil.copy(HERE / "probe-variants" / (name + ".rs"), work / "p" / "src" / "main.rs")
        for cu in ["default"] + CU_SWEEP.get(name, []):
            r = build(work, cu)
            row = dict(variant=name, codegen_units=cu, outlined_closures=sorted(r["outlined_closures"]))
            if r["consume_iter"]:
                body, p = r["consume_iter"]
                sm = difflib.SequenceMatcher(None, a, V.norm(p), autojunk=False)
                row.update(consume_iter_size=len(body), consume_iter_instructions=len(p),
                           equal_instructions=sum(o[2] - o[1] for o in sm.get_opcodes() if o[0] == "equal"))
            rows.append(row)
            print(json.dumps(row, sort_keys=True))
    doc = dict(target_instructions=len(a), baseline_equal_instructions=90, rows=rows,
               best_equal_instructions=max([r.get("equal_instructions", 0) for r in rows]))
    require = V.require
    require(doc["best_equal_instructions"] < 90, "no variant beats the recorded probe")
    out = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    path = HERE / "variants.json"
    if "--write" in sys.argv:
        path.write_text(out)
        print("variants.json written")
    else:
        require(path.read_text() == out, "variants.json matches this build")
        print("variants.json matches")
    print("OK: best variant %d of %d target instructions (recorded probe: 90)" % (doc["best_equal_instructions"],
                                                                               len(a)))


if __name__ == "__main__":
    main()
