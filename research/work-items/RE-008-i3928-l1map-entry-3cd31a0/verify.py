#!/usr/bin/env python3
"""Rebuild and reject the unmatched 0x3cd31a0 L1Map entry candidate.

The captured node is read as bytes and never executed. Only the independently
authored Rust boundary-test binary is run. No registry or gate data is changed.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone import CS_OP_IMM

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
BASE = ROOT / "research/work-items/RE-008-node115-l1map-entry-layouts"
spec = importlib.util.spec_from_file_location("entry_tools", BASE / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)

START, END = 0x3CD31A0, 0x3CD354C
CALLER_SITE = 0x366F7E0
CALLER_FDE = (0x366F430, 0x366F8FF)
TARGET = ROOT / "artifacts/node/115/hl-node"
EXPECTED_LAYOUT = "type Value = ([u64; 2], L1Map<u64, [u64; 5]>);"
WRONG_LAYOUT = "type Value = (String, String);"
ANCHORS = {
    0x3CD31CA: "4883f820",                 # demote below 32
    0x3CD3296: "49837e183f",               # promote above 63 on a miss
    0x3CD33C0: "48c1e003488d34c0",         # outer allocation stride 72
    0x3CD340A: "e821bc8eff",               # direct tree-entry call
    0x3CD342A: "418b5701",                 # 20-byte key tail
    0x3CD34B6: "c60303",                   # small vacant result tag
    0x453273E: "488d5f48",                 # outer cleanup stride 72
    0x453277C: "498b4ccf10",               # nested map at value offset 16
    0x45327D6: "48c1e104488d3449",         # inner allocation stride 48
}


def _strict_object_pairs_216_2234(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def run(cmd, **kwargs):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kwargs).stdout


def digest(data):
    return hashlib.sha256(data).hexdigest()


def masked_diffs(code, target, rels):
    mask = {i for r in rels for i in range(r["offset"], r["offset"] + r["width"])}
    return [i for i in range(min(len(code), len(target)))
            if i not in mask and code[i] != target[i]]


def target_observations(data, authenticate=True):
    if authenticate:
        assert digest(data) == V.SHA, "target digest mismatch"
    fdes = V.fde_extents(data)[1]
    fde = next(f for f in fdes if f["start"] == START)
    assert fde["end"] == END and fde["lsda"] is not None
    for va, text in ANCHORS.items():
        want = bytes.fromhex(text)
        assert data[V.va_off(data, va):V.va_off(data, va) + len(want)] == want, hex(va)
    hits = V.rel32_callers(data, START)
    assert hits == [CALLER_SITE], [hex(x) for x in hits]
    caller = next(f for f in fdes if f["start"] <= CALLER_SITE < f["end"])
    assert (caller["start"], caller["end"]) == CALLER_FDE
    body = data[V.va_off(data, START):V.va_off(data, END)]
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    insns = list(md.disasm(body, START))
    assert sum(i.size for i in insns) == len(body)
    assert insns[-1].address + insns[-1].size == END
    direct_calls = []
    for insn in insns:
        if insn.mnemonic == "call" and insn.operands and insn.operands[0].type == CS_OP_IMM:
            dest = insn.operands[0].imm
            direct_calls.append({"site": hex(insn.address), "destination": hex(dest)})
    assert any(row["destination"] == hex(0x35BF030) for row in direct_calls)
    rela = run(["readelf", "-rW", str(TARGET)])
    relative_slots = []
    for line in rela.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "R_X86_64_RELATIVE" and int(parts[-1], 16) == START:
            relative_slots.append(hex(int(parts[0], 16)))
    assert relative_slots == []
    return {
        "fde": [hex(START), hex(END)],
        "bytes": len(body),
        "body_sha256": digest(body),
        "lsda": hex(fde["lsda"]),
        "instruction_count": len(insns),
        "direct_calls": direct_calls,
        "direct_xrefs": [{"site": hex(CALLER_SITE), "caller_fde": [hex(CALLER_FDE[0]), hex(CALLER_FDE[1])]}],
        "relative_slots": relative_slots,
        "instruction_anchors": {hex(k): v for k, v in ANCHORS.items()},
    }, body, fde


def build(tmp, users):
    tmp = Path(tmp)
    combined = V.FOUNDATION.read_text() + "\n" + users
    (tmp / "l1map.rs").write_text(combined)
    (tmp / "candidate.rs").write_text((HERE / "candidate.rs").read_text())
    run(["rustc", "+1.95.0", *V.BRIDGE, str(HERE / "bridge.rs"), "-o", "libbridge.rlib"], cwd=tmp)
    run(["rustc", "+1.95.0", *V.FLAGS, "--crate-name=down", "-L", ".", "--extern",
         "bridge=libbridge.rlib", "candidate.rs", "-o", "down.so", *V.LINK], cwd=tmp)
    secs = V.sections(tmp)
    probe_obj, = secs[".text.probe_a"]
    entries = {r["symbol"] for r in V.relocs(probe_obj, ".text.probe_a")
               if re.search(r"L1Map.*5entry", r["symbol"])}
    sym, = entries
    _, code, rels, lsda, binding = V.extract(tmp, secs, sym)
    obj, = secs[".text." + sym]
    disasm = run(["objdump", "-dr", "-j", ".text." + sym, str(obj)])
    disasm = disasm.replace(str(obj), "candidate.o")
    disasm = "\n".join(line.rstrip() for line in disasm.splitlines()) + "\n"
    return {
        "symbol": sym,
        "binding": binding,
        "code": code,
        "relocations": rels,
        "lsda": lsda,
        "disassembly": disasm,
        "combined_source_sha256": digest(combined.encode()),
    }


def behavior_tests():
    with tempfile.TemporaryDirectory(prefix="entry-a-test-", dir=ROOT / "work") as tmp:
        tmp = Path(tmp)
        users = (HERE / "users.rs").read_text()
        (tmp / "l1map.rs").write_text(V.FOUNDATION.read_text() + "\n" + users)
        (tmp / "behavior.rs").write_text((HERE / "behavior.rs").read_text())
        run(["rustc", "+1.95.0", "--edition=2024", "-C", "opt-level=3",
             "-C", "overflow-checks=yes", "--test", "behavior.rs", "-o", "behavior-test"], cwd=tmp)
        output = run([str(tmp / "behavior-test"), "--test-threads=1"], cwd=tmp)
        assert "11 passed; 0 failed" in output
        return output.rstrip() + "\n"


def public_build(row):
    return {
        "source_symbol": row["symbol"],
        "binding": row["binding"],
        "bytes": len(row["code"]),
        "body_sha256": digest(row["code"]),
        "relocations": row["relocations"],
        "lsda_bytes": len(row["lsda"]),
        "combined_source_sha256": row["combined_source_sha256"],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true", help="regenerate recorded outputs after all checks pass")
    args = parser.parse_args()
    data = V.load()
    observations, target, target_fde = target_observations(data)
    users = (HERE / "users.rs").read_text()
    assert EXPECTED_LAYOUT in users
    assert (HERE / "candidate.rs").read_bytes() == (BASE / "candidate.rs").read_bytes()
    assert (HERE / "bridge.rs").read_bytes() == (BASE / "bridge.rs").read_bytes()

    with tempfile.TemporaryDirectory(prefix="entry-a-1-", dir=ROOT / "work") as first, \
         tempfile.TemporaryDirectory(prefix="entry-a-2-", dir=ROOT / "work") as second:
        one = build(first, users)
        two = build(second, users)
    assert one["code"] == two["code"], "candidate bytes are not deterministic"
    assert one["relocations"] == two["relocations"], "candidate relocations are not deterministic"
    assert one["lsda"] == two["lsda"], "candidate LSDA is not deterministic"
    assert one["disassembly"] == two["disassembly"], "candidate disassembly is not deterministic"

    code = one["code"]
    diffs = masked_diffs(code, target, one["relocations"])
    assert len(code) != len(target) and diffs, "unexpected comparison status; review before credit"
    prefix = next((i for i, (a, b) in enumerate(zip(code, target)) if a != b),
                  min(len(code), len(target)))
    raw_equal = sum(a == b for a, b in zip(code, target))
    lsda_target = data[V.va_off(data, target_fde["lsda"]):
                       V.va_off(data, target_fde["lsda"]) + len(one["lsda"])]
    lsda_equal = one["lsda"] == lsda_target

    mutated = bytearray(code)
    mutated[0] ^= 1
    assert masked_diffs(mutated, target, one["relocations"])[0] == 0
    corrupted = bytearray(data)
    corrupted[V.va_off(data, 0x3CD31CA)] ^= 1
    try:
        target_observations(corrupted, authenticate=False)
    except AssertionError:
        pass
    else:
        raise AssertionError("corrupted demotion boundary was accepted")

    wrong_users = users.replace(EXPECTED_LAYOUT, WRONG_LAYOUT)
    assert wrong_users != users
    with tempfile.TemporaryDirectory(prefix="entry-a-wrong-", dir=ROOT / "work") as wrong_tmp:
        wrong = build(wrong_tmp, wrong_users)
    wrong_diffs = masked_diffs(wrong["code"], target, wrong["relocations"])
    assert len(wrong["code"]) != len(target) or wrong_diffs

    behavior_output = behavior_tests()
    target_disasm = run(["objdump", "-d", f"--start-address={START}", f"--stop-address={END}", str(TARGET)])
    target_disasm = target_disasm.replace(str(TARGET), "artifacts/node/115/hl-node")
    target_disasm = "\n".join(line.rstrip() for line in target_disasm.splitlines()) + "\n"
    candidate_public = public_build(one)
    candidate_public.update({
        "target_bytes": len(target),
        "extent_delta_bytes": len(code) - len(target),
        "comparison_mode": "extent-mismatch",
        "registered": False,
        "raw_equal_overlap_bytes": raw_equal,
        "raw_equal_prefix_bytes": prefix,
        "nonrelocation_diff_count": len(diffs),
        "nonrelocation_diff_offsets": diffs,
        "lsda_equal": lsda_equal,
        "tree_entry": "inlined with memcmp; target calls 0x35bf030",
        "callee_equivalence_established": False,
    })
    result = {
        "work_item": HERE.name,
        "issue": 3928,
        "target": "artifacts/node/115/hl-node",
        "target_sha256": V.SHA,
        "source_base": "868ea85f64ca914ece1f4f99e0d2dc117d4a082f",
        "compiler": run(["rustc", "+1.95.0", "--version"]).strip(),
        "build": ["rustc", "+1.95.0", *V.FLAGS, "--crate-name=down", "candidate.rs", *V.LINK],
        "source_sha256": {
            "candidate.rs": digest((HERE / "candidate.rs").read_bytes()),
            "bridge.rs": digest((HERE / "bridge.rs").read_bytes()),
            "users.rs": digest((HERE / "users.rs").read_bytes()),
            "behavior.rs": digest((HERE / "behavior.rs").read_bytes()),
            "foundation_l1_map.rs": digest(V.FOUNDATION.read_bytes()),
        },
        "observations": observations,
        "candidate": candidate_public,
        "negative_controls": {
            "target_anchor_corruption_rejected": True,
            "candidate_byte_corruption_detected_at_offset": 0,
            "wrong_layout": {
                "type": "(String, String)",
                "bytes": len(wrong["code"]),
                "body_sha256": digest(wrong["code"]),
                "nonrelocation_diff_count": len(wrong_diffs),
                "rejected": True,
            },
        },
        "behavior": {
            "test_binary": "independently authored Rust only",
            "passed": 11,
            "failed": 0,
            "boundaries": [0, 1, 31, 32, 33, 63, 64, 65],
            "wrapped_ring_control": True,
            "occupied_hit_no_promotion_control": True,
        },
        "deterministic_builds": 2,
        "credited_fdes": 0,
        "credited_bytes": 0,
        "gate_requested": False,
    }
    if args.write:
        (HERE / "candidate.hex").write_text(code.hex() + "\n")
        (HERE / "candidate.asm").write_text(one["disassembly"])
        (HERE / "target.asm").write_text(target_disasm)
        (HERE / "behavior.log").write_text(behavior_output)
        (HERE / "records.json").write_text(json.dumps(result, indent=2) + "\n")
    assert (HERE / "candidate.hex").read_text().strip() == code.hex(), "stale candidate.hex"
    assert (HERE / "candidate.asm").read_text() == one["disassembly"], "stale candidate.asm"
    assert (HERE / "target.asm").read_text() == target_disasm, "stale target.asm"
    # libtest records wall time even when every case and result agrees.
    def without_elapsed(log):
        return re.sub(r"(?<=; finished in )[0-9]+\.[0-9]+(?=s\n\Z)", "<elapsed>", log)

    assert without_elapsed((HERE / "behavior.log").read_text()) == without_elapsed(behavior_output), "stale behavior.log"
    assert json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_216_2234) == result, "stale records.json"
    print(json.dumps({
        "target_bytes": len(target),
        "candidate_bytes": len(code),
        "extent_delta_bytes": len(code) - len(target),
        "raw_equal_overlap_bytes": raw_equal,
        "raw_equal_prefix_bytes": prefix,
        "nonrelocation_differences": len(diffs),
        "candidate_relocations": len(one["relocations"]),
        "lsda_equal": lsda_equal,
        "deterministic_builds": 2,
        "wrong_layout_bytes": len(wrong["code"]),
        "behavior_tests": "11 passed (8 packet + 3 existing L1Map)",
        "registered": False,
    }, indent=2))
    print(behavior_output, end="")


if __name__ == "__main__":
    main()
