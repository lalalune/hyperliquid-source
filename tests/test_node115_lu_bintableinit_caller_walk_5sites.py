#!/usr/bin/env python3
"""Unit tests for the #279 walk-caller packet verifier.

Tamper controls run FIRST (test_01..test_04) and must each make the
verifier fail; a clean temp copy must pass (test_05); regeneration
and independent recounts follow (test_06..test_09).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SLUG = "RE-001-node115-lu-bintableinit-caller-5sites-walk"
PACKET = os.path.join(ROOT, "research", "work-items", SLUG)
VERIFIER = os.path.join(ROOT, "tools",
                        "node115_lu_bintableinit_caller_walk_5sites.py")
BINARY = os.path.join(ROOT, "artifacts", "node", "115", "hl-node")
STRICT_RE = re.compile(r"^\s*[0-9a-f]+:\t[0-9a-f ]+\t[a-z]")
CALL_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tcall\s+([0-9a-f]+)")
RET_RE = re.compile(r"^\s*([0-9a-f]+):\t[0-9a-f ]+\tret\s*$")


def make_temp_copy():
    tmp = tempfile.mkdtemp(prefix="hl279-")
    packet_dst = os.path.join(tmp, "research", "work-items", SLUG)
    os.makedirs(packet_dst)
    for name in os.listdir(PACKET):
        shutil.copy2(os.path.join(PACKET, name), os.path.join(packet_dst, name))
    tools_dst = os.path.join(tmp, "tools")
    os.makedirs(tools_dst)
    shutil.copy2(VERIFIER, os.path.join(
        tools_dst, "node115_lu_bintableinit_caller_walk_5sites.py"))
    tests_dst = os.path.join(tmp, "tests")
    os.makedirs(tests_dst)
    shutil.copy2(os.path.abspath(__file__), os.path.join(
        tests_dst, "test_node115_lu_bintableinit_caller_walk_5sites.py"))
    bin_dir = os.path.join(tmp, "artifacts", "node", "115")
    os.makedirs(bin_dir)
    os.symlink(BINARY, os.path.join(bin_dir, "hl-node"))
    return tmp, packet_dst


def run_verifier(root, prior_roots=None):
    env = dict(os.environ)
    env["HL279_ROOT"] = root
    if prior_roots is not None:
        env["HL279_PRIOR_ROOTS"] = prior_roots
    elif "HL279_PRIOR_ROOTS" in env:
        del env["HL279_PRIOR_ROOTS"]
    proc = subprocess.run(
        [sys.executable,
         os.path.join(root, "tools",
                      "node115_lu_bintableinit_caller_walk_5sites.py")],
        env=env, capture_output=True, text=True, timeout=600)
    return proc


class TestPacket279(unittest.TestCase):
    def test_01_tamper_hex_flip(self):
        tmp, packet_dst = make_temp_copy()
        try:
            hex_path = os.path.join(
                packet_dst, "bintableinit_caller_walk_5sites.hex")
            with open(hex_path, "r+b") as fh:
                fh.seek(100)
                fh.write(bytes([fh.read(1)[0] ^ 0xFF]))
            proc = run_verifier(tmp)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_02_tamper_strict_count(self):
        tmp, packet_dst = make_temp_copy()
        try:
            rec_path = os.path.join(packet_dst, "records.json")
            with open(rec_path) as fh:
                rec = json.load(fh)
            rec["fde"]["strict"] = 660
            with open(rec_path, "w") as fh:
                json.dump(rec, fh)
            proc = run_verifier(tmp)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_03_tamper_call_site(self):
        tmp, packet_dst = make_temp_copy()
        try:
            obj_path = os.path.join(
                packet_dst, "bintableinit_caller_walk_5sites.objdump.txt")
            with open(obj_path) as fh:
                text = fh.read()
            changed = text.replace("call   63d9880", "call   63d9881", 1)
            self.assertNotEqual(changed, text)
            with open(obj_path, "w") as fh:
                fh.write(changed)
            proc = run_verifier(tmp)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_04_tamper_injected_overlap(self):
        tmp = tempfile.mkdtemp(prefix="hl279-prior-")
        try:
            fake = os.path.join(tmp, "fake-packet")
            os.makedirs(fake)
            with open(os.path.join(fake, "records.json"), "w") as fh:
                json.dump({"exhibits": [
                    {"name": "overlap",
                     "range": "0x63bd900..0x63bda00"}]}, fh)
            proc = run_verifier(ROOT, prior_roots=tmp)
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_05_clean_temp_copy_passes(self):
        tmp, _packet_dst = make_temp_copy()
        try:
            proc = run_verifier(tmp)
            self.assertEqual(proc.returncode, 0, proc.stdout)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_06_regeneration_objdump(self):
        proc = subprocess.run(
            ["objdump", "-d", "--start-address=0x63bd8c0",
             "--stop-address=0x63be4ce", BINARY],
            capture_output=True, text=True, timeout=120)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        regen = [ln for ln in proc.stdout.splitlines()
                 if re.match(r"^\s*[0-9a-f]+:", ln)]
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_5sites.objdump.txt")) as fh:
            exhibit = [ln for ln in fh.read().splitlines()
                       if re.match(r"^\s*[0-9a-f]+:", ln)]
        self.assertEqual(regen, exhibit)

    def test_07_regeneration_hex(self):
        with open(BINARY, "rb") as fh:
            fh.seek(0x63BD8C0 - 0x1000)
            expect = fh.read(3086)
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_5sites.hex"), "rb") as fh:
            actual = fh.read()
        self.assertEqual(actual, expect)
        self.assertEqual(len(actual), 3086)

    def test_08_independent_strict_recount(self):
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_5sites.objdump.txt")) as fh:
            lines = fh.read().splitlines()
        strict = [ln for ln in lines if STRICT_RE.match(ln)]
        self.assertEqual(len(strict), 661)

    def test_09_independent_census(self):
        with open(os.path.join(
                PACKET, "bintableinit_caller_walk_5sites.objdump.txt")) as fh:
            lines = fh.read().splitlines()
        calls = []
        for ln in lines:
            m = CALL_RE.match(ln)
            if m:
                calls.append((int(m.group(1), 16), int(m.group(2), 16)))
        self.assertEqual(len(calls), 23)
        self.assertEqual(sorted(a for a, t in calls if t == 0x63D9880),
                         [0x63BDBCD, 0x63BDEA5, 0x63BDF68,
                          0x63BE099, 0x63BE24A])
        self.assertEqual([a for a, t in calls if t == 0x63D9700],
                         [0x63BE1EE, 0x63BE362, 0x63BE44E,
                          0x63BE487, 0x63BE4C0])
        rets = [int(m.group(1), 16) for ln in lines
                for m in [RET_RE.match(ln)] if m]
        self.assertEqual(rets, [0x63BDAD2])



class Node115LuBintableinitCallerWalk5sitesExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'node115_lu_bintableinit_caller_walk_5sites.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.check('x', 'false')
        with self.assertRaises(ValueError):
            tool.uleb('\x01', 0)
        with self.assertRaises(ValueError):
            tool.uleb(b'\x01\x02', True)
        with self.assertRaises(ValueError):
            tool.read_enc(b'\x01\x00', 0, True)
        with self.assertRaises(ValueError):
            tool.parse_sections('x' * 100)
        with self.assertRaises(ValueError):
            tool.parse_fdes(b'\x00' * 32, 'x')
        with self.assertRaises(ValueError):
            tool.is_addr(True)
        with self.assertRaises(ValueError):
            tool._pair(True, 2)
        with self.assertRaises(ValueError):
            tool._pair(1.5, 2)
        with self.assertRaises(ValueError):
            tool.collect_ranges('0x10..0x20', path=b'x')
        self.assertEqual(tool.uleb(b'\x01', 0), (1, 1))
        self.assertEqual(tool.read_enc(b'\x01\x00', 0, 2), (1, 2))
        self.assertTrue(tool.is_addr('0x12345'))
        self.assertEqual(tool._pair('10', '20'), (16, 32))
        self.assertEqual(tool.collect_ranges('0x10..0x20'), [(16, 32, '')])
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
