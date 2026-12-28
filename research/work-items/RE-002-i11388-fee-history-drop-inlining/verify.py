"""RE-002 #11388: out-of-line drops of the node #115 fee-history poll 0x2a1fd20 (negative result).

  verify.py           derive the #115 facts from the pinned ELF and check records.json
  verify.py --build   also rebuild the probe in every recorded configuration and require the
                      recorded size, similarity and call counts (needs cargo +1.95.0, offline)
  verify.py --write   rebuild and rewrite records.json

Static only. The node #115 ELF is parsed as data. The probe is compiled offline from the
committed harness and its lockfile, and it is never executed.
"""
import argparse
import copy
import difflib
import glob
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
ITEMS = ROOT / "research/work-items"
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RECORDS = HERE / "records.json"
UNWIND = runpy.run_path(str(ITEMS / "RE-005-node115-serialization-unwind-wave1/verify.py"))
Target = runpy.run_path(str(ITEMS / "RE-005-node115-bincode-fork-unwind-records/verify.py"))["Target"]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402

check = bp.require
POLL, POLL_SIZE = 0x2A1FD20, 8013
SDALLOCX_SLOT, DROP_SLOW_SLOT = 0x64DF4A0, 0x64E20F0
# Direct callees of the poll that are drops or helpers kept out of line in #115.
OUT_OF_LINE = {
    0x29E4C10: "drop_in_place<table triple> (3 x {Vec<u8>, Arc store, kind}, 0x78 B)",
    0x29EAF30: "drop of the fee-history coroutine (state byte +0x2a0)",
    0x29E7380: "drop of the range awaitee",
    0x29EF330: "drop of the error enum (tag byte, 0x24-entry jump table)",
    0x230E6E0: "drop of a stored block row",
    0x2310540: "drop of a Vec of 0x50-byte elements (vtable call +0x20)",
    0x14258D0: "out-of-line arithmetic helper (4,108 B)",
}
# (name, codegen units, opt-level, shared generics, concrete Arc store in ext, LLVM inline threshold)
CONFIGS = [
    ("cgu4", 4, None, False, False, None),
    ("cgu1", 1, None, False, False, None),
    ("cgu16", 16, None, False, False, None),
    ("opt2_cgu4", 4, "2", False, False, None),
    ("opts_cgu4", 4, "s", False, False, None),
    ("share_generics_cgu4", 4, None, True, False, None),
    # Round 5: Table.db is an Arc of a concrete store type defined in ext (feature concrete_arc).
    ("concrete_arc_cgu4", 4, None, False, True, None),
    # Diagnostic only: a lowered LLVM inline threshold (not a claim about #115's build flags).
    ("concrete_arc_cgu4_inline180", 4, None, False, True, 180),
    ("concrete_arc_cgu4_inline200", 4, None, False, True, 200),
]
TABLES_DROP, TABLES_DROP_SIZE = 0x29E4C10, 190
# Inferred probe counterpart of each out-of-line drop or helper the #115 poll calls. 0x29e99b0 checks
# state +0x1a0, then +0x188 (= range awaitee at +0x98 plus the RangeFut state offset 0xf0), calls
# 0x29e7380 and tail-calls 0x29e4c10 for tables at +0x20: the blocks_range future drop.
CLASS_OF = {0x29E4C10: "drop_in_place<Tables>", 0x29EAF30: "drop_in_place<fee_history future>",
            0x29E7380: "drop_range_awaitee", 0x29EF330: "drop_in_place<EthApiError>",
            0x230E6E0: "drop_in_place<Block>", 0x2310540: "drop_in_place<Vec<Log>>",
            0x14258D0: "fake_exponential", 0x29E99B0: "drop_in_place<blocks_range future>"}
# 0x29efcc0, 0x29f1000 and 0x29f33e0 (one call each) are the three Vec drops; which is which is not
# established, so they are compared as a multiset.
VEC_SINGLES = (0x29EFCC0, 0x29F1000, 0x29F33E0)
VEC_CLASSES = ("drop_in_place<Vec<Block>>", "drop_in_place<Vec<Receipt>>", "drop_in_place<Vec<Vec<u128>>>")
REG = r"\b(r[a-z0-9]+|e[a-z]{2}|[a-d][lhx]|[sd]il|[sb]pl|r\d+[dwb]?|xmm\d+)\b"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def skeleton(buf):
    out = []
    for ins in MD.disasm(bytes(buf), 0):
        op = ins.op_str
        if ins.mnemonic.startswith("j") or ins.mnemonic == "call":
            op = re.sub(r"^0x[0-9a-f]+$", "T", op)
        op = re.sub(r"rip ([+-]) 0x[0-9a-f]+", "rip+R", op)
        out.append(ins.mnemonic + " " + re.sub(r"0x[0-9a-f]+", "N", re.sub(REG, "R", op)))
    return out


def target_facts(image):
    tgt = Target(image)
    elf = ELFFile(open(TARGET, "rb"))
    text = elf.get_section_by_name(".text")
    base, toff = text["sh_addr"], text["sh_offset"]

    def body(va, size):
        return image[toff + va - base:toff + va - base + size]

    relative = {}
    for r in elf.get_section_by_name(".rela.dyn").iter_relocations():
        if r["r_info_type"] == 8:
            relative[r["r_offset"]] = r["r_addend"]
    check(tgt.fdes[POLL]["range"] == POLL_SIZE, "poll FDE size")
    poll = body(POLL, POLL_SIZE)
    direct, got = {}, {}
    n = 0
    for ins in MD.disasm(poll, POLL):
        n += 1
        if ins.mnemonic == "call" and ins.bytes[0] == 0xE8:
            dst = int(ins.op_str, 16)
            direct[dst] = direct.get(dst, 0) + 1
        elif ins.mnemonic == "call" and ins.bytes[:2] == b"\xff\x15":
            slot = ins.address + ins.size + struct.unpack_from("<i", ins.bytes, 2)[0]
            got[slot] = got.get(slot, 0) + 1
    check(sum(ins.size for ins in MD.disasm(poll, POLL)) == POLL_SIZE, "poll decodes to its FDE end")
    tables = body(0x29E4C10, tgt.fdes[0x29E4C10]["range"])
    tins = list(MD.disasm(tables, 0x29E4C10))
    t_dealloc = sum(1 for i in tins if i.bytes[:2] == b"\xff\x15"
                    and i.address + i.size + struct.unpack_from("<i", i.bytes, 2)[0] == SDALLOCX_SLOT)
    t_slow = sum(1 for i in tins if i.bytes[:2] in (b"\xff\x15", b"\xff\x25")
                 and i.address + i.size + struct.unpack_from("<i", i.bytes, 2)[0] == DROP_SLOW_SLOT)
    t_arc = [i.op_str for i in tins if i.mnemonic.endswith("dec")]
    t_cleanup = [int(i.op_str, 16) for i in tins if i.mnemonic == "call" and i.bytes[0] == 0xE8]
    fut = list(MD.disasm(body(0x29EAF30, tgt.fdes[0x29EAF30]["range"]), 0x29EAF30))
    return {
        "poll": {"start": f"{POLL:#x}", "fde_size": POLL_SIZE, "instructions": n,
                 "direct_calls": {f"{k:#x}": v for k, v in sorted(direct.items())},
                 "got_sdallocx_calls": got.get(SDALLOCX_SLOT, 0)},
        "out_of_line_callees": {f"{a:#x}": {"fde_size": tgt.fdes[a]["range"], "calls_from_poll": direct.get(a, 0),
                                            "role_inferred": r} for a, r in sorted(OUT_OF_LINE.items())},
        "got_slots": {f"{SDALLOCX_SLOT:#x}": f"{relative[SDALLOCX_SLOT]:#x}",
                      f"{DROP_SLOW_SLOT:#x}": f"{relative[DROP_SLOW_SLOT]:#x}"},
        "table_triple_drop": {"start": "0x29e4c10", "fde_size": tgt.fdes[0x29E4C10]["range"],
                              "sdallocx_got_calls": t_dealloc, "arc_drop_slow_got_calls_or_jumps": t_slow,
                              "arc_decrements": t_arc, "cleanup_calls": [f"{c:#x}" for c in t_cleanup]},
        "fee_history_future_drop": {"start": "0x29eaf30", "fde_size": tgt.fdes[0x29EAF30]["range"],
                                    "state_byte": "0x2a0" if any("0x2a0(%rdi)" in i.op_str or "[rdi + 0x2a0]" in i.op_str
                                                                  for i in fut[:8]) else None,
                                    "direct_calls": sorted({i.op_str for i in fut if i.mnemonic == "call"
                                                            and i.bytes[0] == 0xE8})},
    }


def demangle_class(sym):
    s = re.sub(r"17h[0-9a-f]{16}E", "", sym)
    s = re.sub(r"\.llvm\.\d+$", "", s)
    for key, cls in (("Tables$GT$", "drop_in_place<Tables>"), ("9drop_slow", "Arc::drop_slow"),
                     ("Vec$LT$probe..model..Block$GT$", "drop_in_place<Vec<Block>>"),
                     ("Vec$LT$probe..model..Receipt$GT$", "drop_in_place<Vec<Receipt>>"),
                     ("Vec$LT$alloc..vec..Vec$LT$u128", "drop_in_place<Vec<Vec<u128>>>"),
                     ("Vec$LT$probe..model..Log$GT$", "drop_in_place<Vec<Log>>"),
                     ("fake_exponential", "fake_exponential"),
                     ("helpers..fee_history..$u7b$$u7b$closure", "drop_in_place<fee_history future>"),
                     ("blocks_range..$u7b$$u7b$closure", "drop_in_place<blocks_range future>"),
                     ("EthApiError$GT$", "drop_in_place<EthApiError>"), ("model..Block$GT$", "drop_in_place<Block>"),
                     ("drop_range_awaitee", "drop_range_awaitee")):
        if key in s:
            return cls
    if "drop_in_place" in s:
        return "other drop_in_place"
    return None


def symbol_name(obj, sym):
    """Name of a relocation symbol; a section symbol (type 3) is named by its section, so calls
    to local drop glue through `.text.<mangled>` are classified too (round-5 correction)."""
    nm, stype, shndx, _value, _size = obj.syms[sym]
    return obj.section_name(shndx) if stype == 3 else nm


def remark_rows(stderr):
    """LLVM inline remarks for drop_in_place<Tables>: (outcome, caller class, cost, threshold)."""
    rows = set()
    for line in stderr.splitlines():
        m = re.search(r"inline \((success|missed)\): '([^']*)' (?:not )?inlined into '([^']*)'.*?\(cost=(-?\d+), threshold=(\d+)\)", line)
        if m and "Tables$GT$" in m.group(2):
            caller = m.group(3)
            caller = demangle_class(caller) if "drop_in_place" in caller else re.sub(r"17h[0-9a-f]{16}E.*", "", caller)
            rows.add((m.group(1), caller, int(m.group(4)), int(m.group(5))))
    return [list(r) for r in sorted(rows)]


def masked_mismatches(obj, idx, image):
    """Non-relocation byte mismatches of an object function against #115 0x29e4c10."""
    code = bytearray(obj.section(idx))
    if len(code) != TABLES_DROP_SIZE:
        return {"size": len(code), "non_reloc_mismatches": None}
    tgt = bytearray(image[TABLES_DROP - 0x1000:TABLES_DROP - 0x1000 + TABLES_DROP_SIZE])
    for off, _kind, _add, _sym in obj.rel.get(idx, []):
        code[off:off + 4] = tgt[off:off + 4] = b"\0\0\0\0"
    return {"size": len(code), "non_reloc_mismatches": sum(1 for a, b in zip(code, tgt) if a != b)}


def build(name, cgu, opt, share, concrete=False, threshold=None, image=None):
    out = ROOT / "work/RE-002-i11388-fee-history-drop-inlining" / name
    for f in glob.glob(f"{out}/release/deps/probe-*"):
        os.unlink(f)
    env = dict(os.environ)
    cmd = ["cargo", "+1.95.0", "rustc", "--release", "--frozen", "--bin", "probe",
           "--manifest-path", str(HERE / "harness/Cargo.toml"), "--target-dir", str(out),
           "--config", f"profile.release.codegen-units={cgu}"]
    if opt:
        cmd += ["--config", "profile.release.opt-level=" + (opt if opt.isdigit() else f'"{opt}"')]
    env.pop("RUSTFLAGS", None)
    if share:
        env["RUSTC_BOOTSTRAP"] = "1"
        env["RUSTFLAGS"] = "-Zshare-generics=yes -Zunstable-options -Csymbol-mangling-version=legacy"
    if concrete:
        cmd += ["--features", "ext/concrete_arc"]
    if threshold:
        env["RUSTFLAGS"] = f"-Cllvm-args=-inline-threshold={threshold}"
    # -Cremark=inline only prints LLVM's inlining decisions; it does not change code generation.
    r = subprocess.run(cmd + ["--", "-Csave-temps", "-Cremark=inline"], env=env, capture_output=True, text=True)
    check(r.returncode == 0, f"build {name}: {r.stderr[-2000:]}")
    files = [Path(p) for p in sorted(glob.glob(f"{out}/release/deps/probe-*.probe.*-cgu.*.rcgu.o"))]
    funcs = UNWIND["obj_functions"](files)
    tables = sorted({json.dumps(masked_mismatches(o, i, image), sort_keys=True)
                     for o, i, n in funcs if "Tables$GT$" in n and "drop_in_place" in n and "Result" not in n
                     and "$LP$" not in n})
    rows = [f for f in funcs
            if "evm_rpc5boxed28_$u7b$$u7b$closure$u7d$$u7d$17h" in f[2] and "drop_in_place" not in f[2]]
    check(len(rows) == 1, f"{name}: poll closure not unique ({len(rows)})")
    obj, idx, _ = rows[0]
    code = bytearray(obj.section(idx))
    rels = obj.rel.get(idx, [])
    calls, sdallocx, slow = {}, 0, 0
    for off, _kind, _add, sym in rels:
        nm = symbol_name(obj, sym)
        if code[off - 1] == 0xE8:
            cls = demangle_class(nm)
            if cls:
                calls[cls] = calls.get(cls, 0) + 1
        elif code[off - 2:off] == b"\xff\x15" and "sdallocx" in nm:
            sdallocx += 1
        elif code[off - 2:off] in (b"\xff\x15", b"\xff\x25") and "9drop_slow" in nm:
            slow += 1
    for off, _kind, _add, _sym in rels:
        code[off:off + 4] = b"\0\0\0\0"
    return code, {"poll_size": len(code), "direct_calls": dict(sorted(calls.items())), "got_sdallocx_calls": sdallocx,
                  "got_drop_slow_calls": slow, "tables_drop_bodies": [json.loads(x) for x in tables],
                  "tables_drop_inline_remarks": remark_rows(r.stderr)}


def probe_records(image):
    tgt = skeleton(image[POLL - 0x1000:POLL - 0x1000 + POLL_SIZE])
    out = {}
    for name, cgu, opt, share, concrete, threshold in CONFIGS:
        code, rec = build(name, cgu, opt, share, concrete, threshold, image)
        rec["skeleton_ratio"] = round(difflib.SequenceMatcher(None, skeleton(code), tgt, autojunk=False).ratio(), 4)
        rec["config"] = {"codegen_units": cgu, "opt_level": opt or "3", "share_generics": share,
                         "concrete_arc_store": concrete, "llvm_inline_threshold": threshold}
        out[name] = rec
        print(f"{name}: {rec['poll_size']} B, skeleton ratio {rec['skeleton_ratio']}, "
              f"sdallocx {rec['got_sdallocx_calls']}, direct {rec['direct_calls']}")
    return out


def validate(rec, facts):
    check(rec["target"]["sha256"] == SHA, "target digest")
    check(rec["target_facts"] == facts, "target facts differ from the pinned ELF")
    poll = facts["poll"]
    for a, row in facts["out_of_line_callees"].items():
        check(row["calls_from_poll"] >= 2, f"{a} is not called from the poll")
    check(facts["table_triple_drop"]["sdallocx_got_calls"] == 3
          and facts["table_triple_drop"]["arc_drop_slow_got_calls_or_jumps"] == 3, "table drop shape")
    calls = poll["direct_calls"]
    expected = {cls: calls.get(f"{a:#x}", 0) for a, cls in CLASS_OF.items()}
    check(sorted(calls.get(f"{a:#x}", 0) for a in VEC_SINGLES) == [1, 1, 1], "three singleton Vec drops")
    expected.update({cls: 1 for cls in VEC_CLASSES})

    def same_drops(p):
        return ({k: v for k, v in p["direct_calls"].items() if k != "other drop_in_place"} == expected
                and p["got_drop_slow_calls"] == 0 and p["got_sdallocx_calls"] == poll["got_sdallocx_calls"])

    for name, p in rec["probe"].items():
        cfg = p["config"]
        check(p["poll_size"] != poll["fde_size"] or p["skeleton_ratio"] < 1, f"{name} would be a match")
        exact = [b for b in p["tables_drop_bodies"] if b["non_reloc_mismatches"] == 0]
        # Only the concrete Arc store gives #115's 190-byte table-triple drop body.
        check(bool(exact) == cfg["concrete_arc_store"], f"{name}: Tables drop body vs 0x29e4c10")
        if cfg["concrete_arc_store"]:
            check(p["got_drop_slow_calls"] > 0 or cfg["llvm_inline_threshold"] == 180,
                  f"{name}: Arc::drop_slow should be reached through the GOT")
            check("Arc::drop_slow" not in p["direct_calls"], f"{name}: direct Arc::drop_slow call")
        # Only the diagnostic threshold-180 build keeps the same drops out of line as #115.
        check(same_drops(p) == (cfg["llvm_inline_threshold"] == 180), f"{name}: out-of-line drop multiset")
    remarks = rec["probe"]["concrete_arc_cgu4"]["tables_drop_inline_remarks"]
    check(["success", "_ZN5probe5model7evm_rpc12blocks_range28_$u7b$$u7b$closure$u7d$$u7d$", 190, 250] in remarks,
          "default build inlines the Tables drop into the blocks_range poll (cost 190, threshold 250)")
    check(rec["result"] == "negative", "result must stay negative while no configuration matches the poll")


def controls(rec, facts):
    caught = []
    for name, mutate in (
        ("tampered_target_digest", lambda r: r["target"].__setitem__("sha256", "0" * 64)),
        ("wrong_poll_call_count", lambda r: r["target_facts"]["poll"]["direct_calls"].__setitem__("0x29e4c10", 1)),
        ("claimed_default_drop_multiset",
         lambda r: r["probe"]["concrete_arc_cgu4"].update(copy.deepcopy(
             {k: r["probe"]["concrete_arc_cgu4_inline180"][k] for k in ("direct_calls", "got_drop_slow_calls",
                                                                      "got_sdallocx_calls")}))),
        ("tampered_inline180_tables_calls",
         lambda r: r["probe"]["concrete_arc_cgu4_inline180"]["direct_calls"].__setitem__("drop_in_place<Tables>", 1)),
        ("tables_body_mismatch",
         lambda r: r["probe"]["concrete_arc_cgu4"]["tables_drop_bodies"][0].__setitem__("non_reloc_mismatches", 3)),
        ("dyn_arc_body_claimed_exact",
         lambda r: r["probe"]["cgu4"]["tables_drop_bodies"].__setitem__(0, {"size": 190, "non_reloc_mismatches": 0})),
        ("wrong_vec_single_count", lambda r: r["target_facts"]["poll"]["direct_calls"].__setitem__("0x29f1000", 2)),
        ("claimed_positive_result", lambda r: r.__setitem__("result", "match")),
    ):
        bad = copy.deepcopy(rec)
        mutate(bad)
        try:
            validate(bad, facts)
        except ValueError:
            caught.append(name)
            continue
        raise AssertionError(f"control {name} not rejected")
    return caught


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--build", action="store_true")
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args()
    image = TARGET.read_bytes()
    check(hashlib.sha256(image).hexdigest() == SHA, "node #115 digest")
    facts = target_facts(image)
    if a.write:
        rec = {"schema_version": 1, "issue": "#11388", "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA},
               "rustc": subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True).stdout.strip(),
               "target_facts": facts, "probe": probe_records(image), "result": "negative"}
        RECORDS.write_text(json.dumps(rec, indent=1) + "\n", encoding="utf-8")
    rec = json.loads(RECORDS.read_text(encoding="utf-8"))
    validate(rec, facts)
    if a.build and not a.write:
        live = probe_records(image)
        check(live == rec["probe"], "rebuilt probe records differ from records.json")
    print(f"#115 poll {POLL:#x}: {POLL_SIZE} B, {len(facts['poll']['direct_calls'])} direct callees; "
          f"{len(OUT_OF_LINE)} kept out of line, {facts['poll']['got_sdallocx_calls']} sdallocx GOT calls")
    for name, p in rec["probe"].items():
        print(f"probe {name}: {p['poll_size']} B, ratio {p['skeleton_ratio']}, sdallocx {p['got_sdallocx_calls']}, "
              f"Tables drop calls {p['direct_calls'].get('drop_in_place<Tables>', 0)}, "
              f"GOT drop_slow {p['got_drop_slow_calls']}, Tables bodies {p['tables_drop_bodies']}")
    print("controls rejected:", ", ".join(controls(rec, facts)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
