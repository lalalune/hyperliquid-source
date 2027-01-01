#!/usr/bin/env python3
"""Standalone tests for packet RE-001-node115-lu-opt-groups47-51-53-54-55-leaves.

Tamper controls run FIRST: each must make the verifier fail, and a clean
temp copy must pass. The temp-copy layout includes every MANIFEST-referenced
file (packet dir + tools + tests files), per packet #266's lesson.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(
    ROOT, "research", "work-items",
    "RE-001-node115-lu-opt-groups47-51-53-54-55-leaves")
VERIFIER = os.path.join(ROOT, "tools", "node115_lu_opt_groups47_51_53_54_55_leaves.py")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")

PASSED = 0
FAILED = 0


def check(cond, msg):
    global PASSED, FAILED
    if cond:
        PASSED += 1
    else:
        FAILED += 1
        print("FAIL:", msg)


def run_verifier(env_extra):
    env = dict(os.environ)
    env.update(env_extra)
    # The binary is immutable and sha-checked by the verifier itself, so the
    # temp copy reuses the real binary path instead of a cross-device link
    # (/tmp is a separate tmpfs from the workspace).
    env["HL272_BINARY"] = BINARY
    r = subprocess.run([sys.executable, VERIFIER], capture_output=True,
                       text=True, env=env)
    return r.returncode


def make_temp_copy(mutate=None):
    tmp = tempfile.mkdtemp(prefix="hl272-")
    pkt = os.path.join(tmp, "research", "work-items",
                       "RE-001-node115-lu-opt-groups47-51-53-54-55-leaves")
    os.makedirs(pkt)
    for f in sorted(os.listdir(PACKET)):
        shutil.copy(os.path.join(PACKET, f), os.path.join(pkt, f))
    tools_dir = os.path.join(tmp, "tools")
    os.makedirs(tools_dir)
    shutil.copy(VERIFIER, os.path.join(
        tools_dir, "node115_lu_opt_groups47_51_53_54_55_leaves.py"))
    tests_dir = os.path.join(tmp, "tests")
    os.makedirs(tests_dir)
    shutil.copy(os.path.abspath(__file__), os.path.join(
        tests_dir, "test_node115_lu_opt_groups47_51_53_54_55_leaves.py"))
    if mutate:
        mutate(pkt, tmp)
    return tmp, pkt


def pkt_env(tmp):
    return {"HL272_PACKET_DIR": os.path.join(
        tmp, "research", "work-items",
        "RE-001-node115-lu-opt-groups47-51-53-54-55-leaves")}


def main():
    # --- tamper controls FIRST ---
    # 1. hex flip
    def flip_hex(pkt, tmp):
        p = os.path.join(pkt, "lg_extent_max_active_fit.hex")
        b = bytearray(open(p, "rb").read())
        b[0] ^= 0xFF
        open(p, "wb").write(bytes(b))
    tmp, _ = make_temp_copy(flip_hex)
    try:
        check(run_verifier(pkt_env(tmp)) != 0,
              "hex flip did not fail the verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # 2. strict-count change
    def flip_strict(pkt, tmp):
        rec_p = os.path.join(pkt, "records.json")
        rec = json.load(open(rec_p))
        rec["exhibits"][0]["strict_instructions"] += 1
        json.dump(rec, open(rec_p, "w"), indent=1)
    tmp, _ = make_temp_copy(flip_strict)
    try:
        check(run_verifier(pkt_env(tmp)) != 0,
              "strict-count change did not fail the verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # 3. injected overlap via HL272_PRIOR_ROOTS
    fake = tempfile.mkdtemp(prefix="hl272-fake-")
    try:
        rec = {"exhibits": [{"range": "0x63735a0..0x63737b7"}]}
        json.dump(rec, open(os.path.join(fake, "records.json"), "w"))
        check(run_verifier({"HL272_PRIOR_ROOTS": fake}) != 0,
              "injected overlap did not fail the verifier")
    finally:
        shutil.rmtree(fake, ignore_errors=True)
    # 4. value-byte flip (.data slot value)
    def flip_value(pkt, tmp):
        rec_p = os.path.join(pkt, "records.json")
        rec = json.load(open(rec_p))
        rec["leaves"][0]["file_value"] = "0x7"
        json.dump(rec, open(rec_p, "w"), indent=1)
    tmp, _ = make_temp_copy(flip_value)
    try:
        check(run_verifier(pkt_env(tmp)) != 0,
              "value-byte flip did not fail the verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # 5. byte-slot flip (prof_gdump .bss slot)
    def flip_slot(pkt, tmp):
        rec_p = os.path.join(pkt, "records.json")
        rec = json.load(open(rec_p))
        rec["leaves"][3]["value"] = "byte at .bss 0x6713606"
        json.dump(rec, open(rec_p, "w"), indent=1)
    tmp, _ = make_temp_copy(flip_slot)
    try:
        check(run_verifier(pkt_env(tmp)) != 0,
              "byte-slot flip did not fail the verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    # 6. clean temp copy passes
    tmp, _ = make_temp_copy()
    try:
        check(run_verifier(pkt_env(tmp)) == 0,
              "clean temp copy failed the verifier")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # --- regeneration + recount ---
    rec = json.load(open(os.path.join(PACKET, "records.json")))
    data = open(BINARY, "rb").read()
    total_bytes = 0
    total_strict = 0
    for e in rec["exhibits"]:
        a, b = e["range"].split("..")
        s, en = int(a, 16), int(b, 16)
        raw = open(os.path.join(PACKET, e["hex"]), "rb").read()
        check(raw == data[s - 0x1000:en - 0x1000],
              "%s hex regeneration differs" % e["name"])
        out = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % s,
             "--stop-address=%#x" % en, BINARY],
            capture_output=True, text=True, check=True).stdout.splitlines()
        regen = [l for l in out if l.strip() and "file format" not in l]
        stored = [l for l in open(os.path.join(PACKET, e["objdump"])).read().splitlines()
                  if l.strip() and "file format" not in l]
        check(regen == stored, "%s objdump regeneration differs" % e["name"])
        strict = sum(1 for l in stored if STRICT_RE.match(l))
        check(strict == e["strict_instructions"],
              "%s strict recount %d != %d"
              % (e["name"], strict, e["strict_instructions"]))
        total_bytes += en - s
        total_strict += e["strict_instructions"]
    check(total_bytes == 1472, "total bytes %d != 1472" % total_bytes)
    check(total_strict == 402, "total strict %d != 402" % total_strict)
    check(rec["remaining_unclassified_after"] == 116, "remaining != 116")

    print("%d passed, %d failed" % (PASSED, FAILED))
    sys.exit(0 if FAILED == 0 else 1)



import ast as _ast
import unittest as _ut


def _load_ok():
    # Extract ok() by AST: importing the verifier may run it against
    # the materialised hl-node artifact.
    src = open(VERIFIER).read()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "ok"]
    assert len(nodes) == 1
    ns = {"PASS": 0, "FAIL": 0, "passes": [], "FAILURES": []}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), VERIFIER, "exec"), ns)
    return ns


class OkExactTests(_ut.TestCase):
    def test_ok_exact(self):
        ns = _load_ok()
        for cond, msg in ((1, "x"), ("false", "x"), ([1], "x"), (True, 123), (False, None)):
            with self.assertRaisesRegex(ValueError, "exact bool condition and str message"):
                ns["ok"](cond, msg)
        ns["ok"](True, "checked fact")
        self.assertEqual(ns["PASS"], 1)


if __name__ == "__main__":
    main()
