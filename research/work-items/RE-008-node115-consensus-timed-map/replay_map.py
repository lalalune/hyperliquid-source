#!/usr/bin/env python3
"""RE-008. Timed map writer and the equal-length early tail duplication control."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
TREE = HERE.parent/"RE-008-node115-consensus-tree-writers"
sys.path.insert(0, str(TREE))
import replay_trees as trees
from replay_trees import ROOT, SHA, DEPTH, depth, Object, Target, check, compare, sha
from replay_timed import check_callees

PINS = {
    **trees.PINS,
    TREE/"maps.rs": "22bc4a8425a845e840fd44b61fcdca32e45ba144f055de60a0bb67f9cb03a76d",
    TREE/"map_cases.rs": "bd15c9a81bebe4183610fcbb4fcbbb75219717b018befe4b4d3c17e05a78eeab",
    TREE/"map_address.rs": "92bd7814d2af4e85b33bf1789df6cab4fc889c5a7350b4bdd1f24edc7ed20259",
    TREE/"associated.json": "48ed47f0c8ba55df5ab4077c840047d16794f8be011af297cb93cfcb7e7f295c",
    TREE/"replay_trees.py": "770ef5991d7798ddde1651a0732e89785c715dbd4e40e74614083a3fb4b7d403",
}
START = 0x51ffde0
ROLES = "compact address compact signature ascend_site unwrap"
FLAGS = trees.FLAGS[:-2]+["-Zrandomize-layout", "-Zlayout-seed=7"]


def prepare(folder):
    src = (depth.HERE/"write.rs").read_text()
    tail = "self.1.encode(enc)?;\n        Ok(())"
    check(src.count(tail) == 1, "tuple result")
    src = src.replace(tail, "self.1.encode(enc)")
    maps = (TREE/"maps.rs").read_text()
    begin = maps.index("impl Encode for BTreeMap<[u8; 20], (u64, Signature)>")
    maps = maps[:begin]+(HERE/"timed_map.rs").read_text()+"\n"+maps[maps.index("type Votes ="):]
    # Keep the corresponding timed queue monomorphizations in the same build.
    root = "        timeout_ref as *const (),"
    maps = maps.replace(root, root+"\n        tc_buffer as *const (),\n        tc_count as *const (),"
                        "\n        tc_borrow as *const (),")
    unit = "\n".join([src, (DEPTH/"writers.rs").read_text(), (DEPTH/"queues.rs").read_text(), maps])
    dest = folder/depth.SOURCE
    dest.parent.mkdir(parents=True)
    dest.write_text(trees.associated(unit))
    shutil.copyfile(depth.PACKED, dest.with_name(depth.PACKED.name))
    cases = dest.with_name("map_cases.rs")
    cases.write_text((TREE/"map_cases.rs").read_text()+"\n"+(HERE/"empty.rs").read_text())
    return dict(source_sha256=sha(dest.read_bytes()), tests_sha256=sha(cases.read_bytes()))


def build(folder, control):
    flags = FLAGS+([] if control else ["-Cllvm-args=-disable-early-taildup"])
    env = dict(os.environ, RUSTC_BOOTSTRAP="cs_bincode_enc")
    command = flags+["--emit=obj", depth.SOURCE]
    subprocess.run(command, cwd=folder, env=env, check=True)
    units = [Object(p.read_bytes()) for p in sorted(folder.glob("cs_bincode_enc.cs_bincode_enc.*.rcgu.o"))]
    check(len(units) == 2, "ThinLTO units")
    info = dict(flags=command)
    if not control:
        info["tests"] = flags+["--test", depth.SOURCE, "-o", "cases"]
        subprocess.run(info["tests"], cwd=folder, env=env, check=True)
        subprocess.run(["./cases", "--test-threads=1"], cwd=folder, check=True)
    return units, info


def select(units):
    return trees.find(units, "BTreeMapAhj14_Ty", "6Encode6encode", "9VecWriter")


def evaluate(t, folder):
    inv, _ = trees.prior_results(t)
    ops = {int(r["pc"], 16): r for r in trees.table("operands.tsv")}
    callers = trees.incoming(t, START, inv, ops)
    check([(c["caller"], c["pc"]) for c in callers] == [(0x4de66a0, 0x4de66b2)], "incoming call")
    previous = json.loads((TREE/"associated.json").read_bytes())
    gap, = [g for g in previous["gaps"] if g["start"] == START]
    dst = t.body(START)
    check(gap["target_body_sha256"] == sha(dst) and len(dst) == 940
          and len(bytes.fromhex(gap["source_hex"])) == 816, "earlier comparison")
    meta = prepare(folder)
    ctrl, negative = build(folder, True)
    old, _, j = select(ctrl)
    fields = [dict(offset=o, type=k, addend=a, width=4) for o, k, a, *_ in old.relocs(j)]
    before = compare(old.body(j), dst, fields)
    check(len(old.body(j)) == len(dst) and not before["relocation_qualified"], "control body")
    negative.update(source_hex=old.body(j).hex(), object_relocations=list(old.relocs(j)), comparison=before)
    units, build_info = build(folder, False)
    obj, symbol, idx = select(units)
    raw = obj.body(idx)
    locations = {}
    trees.LOCAL["signature"] = (0x59681d0, "5Words", "9VecWriter")
    bound = trees.bind(t, units, obj, idx, START, ROLES, locations)
    row = dict(start=START, end=t.ends[START], name="timeout_write", callers=callers,
               source_offset=0, source_symbol=symbol, source_body_sha256=sha(raw),
               target_body_sha256=sha(dst), **bound)
    check([r["offset"] for r in row["relocations"]] == [45, 562, 600, 688, 926, 932], "RELA offsets")
    # Recheck the earlier signature writer (hex evidence) and the three
    # binary-backed destinations in this function against the live registry.
    queue = json.loads((trees.PRIOR/"records.json").read_bytes())
    verified = check_callees(queue["records"], t)
    dests = {s["resolved"] for s in row["sites"] if "resolved" in s}
    reg = trees.load_registry(dests)
    for va in dests:
        if va == 0x59681d0:
            check(reg[va]["id"] == verified[hex(va)], "signature leaf")
        else:
            trees.registered_body(reg, t, va)
    pending = set(previous["coverage"]["missing"])
    check(len(pending) == 15 and pending <= inv.keys(), "baseline")
    pending.remove(START)
    coverage = dict(total=len(inv), matched=len(inv)-len(pending), missing=sorted(pending),
                    total_bytes=sum(len(t.body(a)) for a in inv),
                    matched_bytes=sum(len(t.body(a)) for a in inv.keys()-pending))
    return dict(target_sha256=SHA, build=dict(**meta, **build_info), records=[row], locations=locations,
                callees={hex(a): reg[a]["id"] for a in sorted(reg)}, control=negative, coverage=coverage), raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    for path, digest in PINS.items():
        check(sha(path.read_bytes()) == digest, path.name)
    with tempfile.TemporaryDirectory(dir=ROOT/"work") as folder:
        doc, raw = evaluate(Target(), Path(folder))
    for name, data in [("records.json", (json.dumps(doc, indent=2, sort_keys=True)+"\n").encode()), ("bodies.bin", raw)]:
        path = HERE/name
        if args.write and not path.exists():
            path.write_bytes(data)
        check(path.read_bytes() == data, name)
    print("node #115", SHA)
    print("control differing bytes outside relocations",
          len(doc["control"]["comparison"]["non_relocation_difference_offsets"]))
    print(hex(START), "raw", doc["records"][0]["comparison"]["raw_equal_bytes"], "/", len(raw),
          "6 RELAs, full layout equal, opcode, displacement and pointer controls rejected")
    print(doc["callees"])
    print({k: v for k, v in doc["coverage"].items() if k != "missing"})


if __name__ == "__main__":
    main()
