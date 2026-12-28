#!/usr/bin/env python3
"""MIT. RE-006 probe for node #115 0x518f240 (level self-check, l1/src/book/level.rs:32:54).

  python3 research/work-items/RE-006-node115-level-check-518f240/check.py             static: bodies.bin vs target
  python3 research/work-items/RE-006-node115-level-check-518f240/check.py --build     cargo +1.95.0 build of crate/,
                                                                                      rewrites bodies.bin + records.json
  python3 research/work-items/RE-006-node115-level-check-518f240/check.py --variants  rebuild one-edit source variants
  python3 research/work-items/RE-006-node115-level-check-518f240/check.py --diff      structural diff of bodies.bin

VARIANTS maps a name to (old, new) edits on crate/roots.rs (crate/Cargo.toml for cgu1, crate/main.rs for root lines).
"""
import difflib
import glob
import hashlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location(
    "lc", ROOT / "research/work-items/RE-006-node115-link-cgu-a-twins/verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)

TARGET = 0x518f240
PAT = "7lvcheck17h"

L1 = "    for (&key, &i) in level.priorities.iter().rev() {\n"
L2 = "        if orders.get(i).is_some() { let _ = level.ring.iter().any(|e| e.key == key); }\n"
TAIL = ("    let mut cur = level.first;\n    while let Some(i) = cur {\n        let Some(o) = orders.get(i) else { break };\n"
        "        let _ = u64::try_from(o.sz).unwrap();\n        cur = o.next;\n    }\n")
KREF = "    for (k, &i) in level.priorities.iter().rev() {\n"
FIELDS = "level.ring.iter().any(|e| e.key.priority == k.priority && e.key.oid == k.oid)"
ATTR = chr(35) + "[inline]"
NEVER = chr(35) + "[inline(never)]"
WALK = ("\n" + ATTR + "\nfn walk(level: &Level, orders: &Slab<Order>) {\n" + TAIL + "}\n")
HELPER = ("\n" + ATTR + "\nfn rev_check(level: &Level, orders: &Slab<Order>) {\n" + L1 + L2 + "    }\n}\n")
VARIANTS = {
    "let_else_fields": [(L1 + L2, KREF + "        let Some(_o) = orders.get(i) else { continue };\n        let _ = " + FIELDS + ";\n")],
    "is_some_fields": [(L1 + L2, KREF + "        if orders.get(i).is_some() { let _ = " + FIELDS + "; }\n")],
    "deref_key_eq": [(L1 + L2, KREF + "        if orders.get(i).is_some() { let _ = level.ring.iter().any(|e| e.key == *k); }\n")],
    "copy_key_in_arm": [(L1 + L2, KREF + "        if orders.get(i).is_some() { let key = *k; let _ = level.ring.iter().any(|e| e.key == key); }\n")],
    "filter_next": [(L2, "        if orders.get(i).is_some() { let _ = level.ring.iter().filter(|e| e.key == key).next(); }\n")],
    "for_each": [(L1, "    level.priorities.iter().rev().for_each(|(&key, &i)| {\n"), ("    }\n" + TAIL, "    });\n" + TAIL)],
    "rev_loop_in_helper": [(L1 + L2 + "    }\n", "    rev_check(level, orders);\n"), ("\n" + NEVER + "\npub fn lvcheck", HELPER + "\n" + NEVER + "\npub fn lvcheck")],
    "tail_first": [(L1 + L2 + "    }\n" + TAIL, TAIL + L1 + L2 + "    }\n")],
    "tail_match": [("        let Some(o) = orders.get(i) else { break };\n", "        let o = match orders.get(i) { Some(o) => o, None => break };\n")],
    "cgu1": [("overflow-checks = true\n", "overflow-checks = true\ncodegen-units = 1\n")],
    "cgu4": [("overflow-checks = true\n", "overflow-checks = true\ncodegen-units = 4\n")],
    "cgu64": [("overflow-checks = true\n", "overflow-checks = true\ncodegen-units = 64\n")],
    "debug1": [("overflow-checks = true\n", "overflow-checks = true\ndebug = 1\n")],
    "panic_abort": [("overflow-checks = true\n", "overflow-checks = true\npanic = \"abort\"\n")],
    "tail_in_inline_helper": [(TAIL + "}\n", "    walk(level, orders);\n}\n" + WALK)],
    "tail_in_closure": [(TAIL, "    let walk = || {\n" + TAIL + "    };\n    walk();\n")],
    "filter_for": [(L1 + L2, "    for (&key, _) in level.priorities.iter().rev().filter(|&(_, &i)| orders.get(i).is_some()) {\n        let _ = level.ring.iter().any(|e| e.key == key);\n")],
    "if_let_some": [(L2, "        if let Some(_) = orders.get(i) { let _ = level.ring.iter().any(|e| e.key == key); }\n")],
    "ring_find": [(L2, "        if orders.get(i).is_some() { let _ = level.ring.iter().find(|e| e.key == key); }\n")],
    "ring_position": [(L2, "        if orders.get(i).is_some() { let _ = level.ring.iter().position(|e| e.key == key); }\n")],
    "try_into": [("let _ = u64::try_from(o.sz).unwrap();", "let _: u64 = o.sz.try_into().unwrap();")],
    "no_premove_root": [("    b(r::premove as fn(_, _) -> _);\n", ""),
                        ("pub fn premove(m: &mut L1Map<PriorityKey, usize>, k: &PriorityKey) -> Option<usize> {\n    m.remove(k)\n}\n", "")],
}


def compare(tgt, body):
    return {
        "exact_normalized_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), False), v.norm(v.insns(body, 0), False)),
        "structural_diff_lines": v.ndiff(v.norm(v.insns(tgt, 0), True), v.norm(v.insns(body, 0), True)),
    }


def target():
    data, text, ends = v.census.load_target()
    return v.census.tbytes(data, text, TARGET, ends[TARGET])


def build(crate, tgt):
    out = tempfile.mkdtemp(prefix="re006-lvck-")
    try:
        env = dict(os.environ, CARGO_TARGET_DIR=out)
        r = subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--locked", "--",
                            "--emit=obj,link", "-C", "save-temps"], cwd=crate, env=env, capture_output=True, text=True)
        if r.returncode:
            raise SystemExit(r.stderr[-3000:])
        best = None
        for p in sorted(glob.glob(out + "/release/deps/*.rcgu.o")):
            raw = open(p, "rb").read()
            if raw[:4] != b"\x7fELF":
                continue
            for syms, body, rels in v.census.object_functions(raw):
                if any(PAT in s for s in syms):
                    c = compare(tgt, body)
                    if best is None or c["structural_diff_lines"] < best[0]["structural_diff_lines"]:
                        best = (c, body, sorted(syms)[0])
        if best is None:
            raise SystemExit("lvcheck body not found")
        return best
    finally:
        shutil.rmtree(out, ignore_errors=True)


def panic_order(body):
    """Cold blocks after the last ret, each with the in-body branch offsets that reach it."""
    ins = v.insns(body, 0)
    last_ret = max(i.address for i in ins if i.mnemonic == "ret")
    starts = sorted({int(i.op_str, 16) for i in ins if i.mnemonic.startswith("j") and i.op_str.startswith("0x")
                     and int(i.op_str, 16) > last_ret})
    out = []
    for st in starts:
        src = [i.address for i in ins if i.mnemonic.startswith("j") and i.op_str == hex(st)]
        out.append((st, src))
    srcs = sorted(a for _, s in out for a in s)
    return [(hex(st), [hex(a) for a in s], [srcs.index(a) + 1 for a in s]) for st, s in out]


def main():
    tgt = target()
    if "--build" in sys.argv:
        c, body, sym = build(HERE / "crate", tgt)
        (HERE / "bodies.bin").write_bytes(body)
        rec = dict(target=hex(TARGET), target_size=len(tgt), target_sha256=hashlib.sha256(tgt).hexdigest(),
                   symbol=sym, size=len(body), body_sha256=hashlib.sha256(body).hexdigest(), **c)
        (HERE / "records.json").write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    if "--variants" in sys.argv:
        for name, edits in VARIANTS.items():
            d = Path(tempfile.mkdtemp(prefix="re006-lvck-var-")) / "crate"
            shutil.copytree(HERE / "crate", d)
            for old, new in edits:
                f = d / ("Cargo.toml" if old.startswith("overflow") else "main.rs" if "b(r::" in old else "roots.rs")
                s = f.read_text(encoding="utf-8")
                if s.count(old) != 1:
                    raise SystemExit(f"variant {name}: edit anchor not unique")
                f.write_text(s.replace(old, new), encoding="utf-8")
            t = d / "Cargo.toml"
            t.write_text(t.read_text(encoding="utf-8").replace("../../../../", str(ROOT) + "/"), encoding="utf-8")
            c, body, _ = build(d, tgt)
            shutil.rmtree(d.parent, ignore_errors=True)
            print(f"variant {name}: built {len(body)} B, {c}")
        return 0
    body = (HERE / "bodies.bin").read_bytes()
    if "--panics" in sys.argv:
        for name, blob in (("target", tgt), ("probe", body)):
            print(name, "cold blocks in layout order (start, branch sources, source rank by address):",
                  panic_order(blob))
        return 0
    rec = json.loads((HERE / "records.json").read_text(encoding="utf-8"))
    if "--diff" in sys.argv:
        t = v.norm(v.insns(tgt, 0), True)
        b = v.norm(v.insns(body, 0), True)
        print("\n".join(difflib.unified_diff(t, b, "target", "probe", n=1, lineterm="")))
        return 0
    c = compare(tgt, body)
    ok = (hashlib.sha256(body).hexdigest() == rec["body_sha256"] and len(body) == rec["size"]
          and hashlib.sha256(tgt).hexdigest() == rec["target_sha256"] and all(c[k] == rec[k] for k in c))
    print(hex(TARGET), len(tgt), "B target; probe", len(body), "B", c, "ok" if ok else "MISMATCH")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
