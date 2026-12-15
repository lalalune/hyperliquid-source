#!/usr/bin/env python3
"""Unit tests for the RE-001-node115-lu-bintableinit-caller-walk-20rsp packet.

Runs the TEMP copy's verifier (never the original path), plus independent
recounts and a regeneration comparison. Temp roots are workspace-adjacent
so the verifier's ROOT/../hl-wt-calls* prior glob resolves, and the binary
is a symlink, not a shim.
"""

import tempfile as _prior_tempfile
import json
import os
import re
import shutil
import subprocess
import sys
import unittest
import tempfile

WT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLUG = "RE-001-node115-lu-bintableinit-caller-2sites-walk-20rsp"
SCRATCH = _prior_tempfile.gettempdir()
BIN = os.path.join(WT, "artifacts", "node", "115", "hl-node")
VERIFIER = "node115_lu_bintableinit_caller_walk_20rsp_2sites.py"
PACKET_FILES = ["README.md", "EVIDENCE.md", "records.json", "MANIFEST.sha256",
                "bintableinit_caller_walk_20rsp_2sites.hex",
                "bintableinit_caller_walk_20rsp_2sites.objdump.txt"]

fails = []


# Temporary mutation roots use the same authenticated public reference input.
import os as _prior_os
import sys as _prior_sys
_NODE115_PRIOR_ROOT = _prior_os.path.dirname(_prior_os.path.dirname(_prior_os.path.abspath(__file__)))
_prior_os.environ["NODE115_PRIOR_ROOT"] = _NODE115_PRIOR_ROOT
_prior_os.environ["PYTHONPATH"] = _prior_os.path.join(_NODE115_PRIOR_ROOT, "tools") + _prior_os.pathsep + _prior_os.environ.get("PYTHONPATH", "")
_prior_sys.path.insert(0, _prior_os.path.join(_NODE115_PRIOR_ROOT, "tools"))
import node115_prior_corpus as prior_corpus


def check(name, ok, detail=""):
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else " :: " + str(detail)))
    if not ok:
        fails.append(name)


def make_temp():
    tmp = tempfile.mkdtemp(prefix="test-tmp-", dir=SCRATCH)
    os.makedirs(os.path.join(tmp, "tools"))
    shutil.copy(os.path.join(WT, "tools", VERIFIER), os.path.join(tmp, "tools", VERIFIER))
    pkt = os.path.join(tmp, "research", "work-items", SLUG)
    os.makedirs(pkt)
    for f in PACKET_FILES:
        shutil.copy(os.path.join(WT, "research", "work-items", SLUG, f),
                    os.path.join(pkt, f))
    art = os.path.join(tmp, "artifacts", "node", "115")
    os.makedirs(art)
    os.symlink(BIN, os.path.join(art, "hl-node"))
    return tmp


def run_verifier(tmp):
    return subprocess.run([sys.executable, os.path.join(tmp, "tools", VERIFIER)],
                          capture_output=True, text=True).returncode


def tamper(name, fn):
    tmp = make_temp()
    try:
        fn(os.path.join(tmp, "research", "work-items", SLUG))
        rc = run_verifier(tmp)
        check("tamper fails: " + name, rc != 0, "exit %d" % rc)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


# clean temp copy passes
tmp = make_temp()
try:
    rc = run_verifier(tmp)
    check("clean temp verifier passes", rc == 0, "exit %d" % rc)
finally:
    shutil.rmtree(tmp, ignore_errors=True)


def flip_hex(pkt):
    p = os.path.join(pkt, "bintableinit_caller_walk_20rsp_2sites.hex")
    b = bytearray(open(p, "rb").read())
    b[100] ^= 0xFF
    open(p, "wb").write(bytes(b))


def strict_change(pkt):
    p = os.path.join(pkt, "records.json")
    r = json.load(open(p))
    r["window"]["strict_lines"] = 257
    r["exhibits"][0]["strict_lines"] = 257
    json.dump(r, open(p, "w"))


def site_change(pkt):
    p = os.path.join(pkt, "records.json")
    r = json.load(open(p))
    r["exhibits"][0]["bin_table_init_sites"][0] = "0x63cdaa9"
    r["bin_table_init_sites"][0]["site"] = "0x63cdaa9"
    json.dump(r, open(p, "w"))


def inject_overlap(pkt):
    # Partial overlap of #281's prior window 0x63c8d60..0x63c94fc (not an
    # exact copy, so the verifier's exact-window self-exclusion cannot hide it).
    p = os.path.join(pkt, "records.json")
    r = json.load(open(p))
    r["exhibits"].append({"name": "injected", "range": "0x63c8d60..0x63c8d70"})
    json.dump(r, open(p, "w"))


tamper("hex flip", flip_hex)
tamper("strict-count change", strict_change)
tamper("call-site change", site_change)
tamper("injected partial overlap", inject_overlap)

# independent recounts from the exhibit objdump
obj = open(os.path.join(WT, "research", "work-items", SLUG,
                        "bintableinit_caller_walk_20rsp_2sites.objdump.txt")).read()
strict = [l for l in obj.splitlines()
          if re.match(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]", l)]
check("independent strict recount", len(strict) == 258, len(strict))
check("independent bti census",
      sum(1 for l in strict if re.search(r"\tcall\s+63d9880", l)) == 2)
check("independent miss census",
      sum(1 for l in strict if re.search(r"\tcall\s+63d9700", l)) == 2)
check("independent ret census",
      sum(1 for l in strict if re.search(r"\tret\s*$", l)) == 1)

# regeneration comparison: strip everything through the 'file format' line
def strip_head(text):
    lines = text.splitlines()
    for i, l in enumerate(lines):
        if "file format" in l:
            return lines[i + 1:]
    return lines


fresh = subprocess.run(["objdump", "-d", "--start-address=0x63cd910",
                        "--stop-address=0x63cddce", BIN],
                       capture_output=True, text=True).stdout
check("objdump regeneration", strip_head(fresh) == strip_head(obj))

print("TESTS FAIL count: %d" % len(fails))
sys.exit(1 if fails else 0)



class Node115LuBintableinitCallerWalk20rsp2sitesExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import ast
        import bisect
        import re
        import struct
        import types
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(root, 'tools', 'node115_lu_bintableinit_caller_walk_20rsp_2sites.py')
        tree = ast.parse(open(path).read())
        keep = []
        for node in tree.body:
            if isinstance(node, ast.FunctionDef):
                keep.append(node)
            elif isinstance(node, ast.Assign):
                value = node.value
                if isinstance(value, (ast.Constant, ast.List, ast.Tuple,
                                      ast.Dict, ast.Set)):
                    keep.append(node)
                elif (isinstance(value, ast.Call) and
                        ast.unparse(value.func).startswith(
                            ('os.path.', 're.compile'))):
                    keep.append(node)
        ns = {'os': os, 're': re, 'struct': struct, 'bisect': bisect,
              '__file__': path, 'starts': [0x1000, 0x2000],
              'fdes': [(0x1000, 0x2000), (0x2000, 0x3000)],
              'data': b'\x00' * 64}
        exec(compile(ast.Module(body=keep, type_ignores=[]), 'tool', 'exec'), ns)
        tool = types.SimpleNamespace(**ns)
        with self.assertRaises(ValueError):
            tool.check('x', 'false')
        with self.assertRaises(ValueError):
            tool.toff(True)
        with self.assertRaises(ValueError):
            tool.num(True)
        with self.assertRaises(ValueError):
            tool.num(1.9)
        with self.assertRaises(ValueError):
            tool.uleb('\x01', 0)
        with self.assertRaises(ValueError):
            tool.uleb(b'\x01\x02', True)
        with self.assertRaises(ValueError):
            tool.read_encoded(b'\x01\x00', 0, True)
        with self.assertRaises(ValueError):
            tool.calls_to(123)
        self.assertEqual(tool.toff(0x2000), 0x1000)
        self.assertEqual(tool.num('10'), 16)
        self.assertEqual(tool.uleb(b'\x01', 0), (1, 1))
        self.assertEqual(tool.read_encoded(b'\x01\x00', 0, 2), (1, 2))
        tool.collect({'exhibits': [{'range': '10..20'}]})
        self.assertIn((16, 32), tool.priors)
        tool._exact_tables()
