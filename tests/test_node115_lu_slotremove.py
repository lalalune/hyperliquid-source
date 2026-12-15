"""Unit tests for the node #115 lu slot-remove packet.

Regeneration comparison + tamper control + census spot checks for the
0x63acb40 remove helper. Static only; never executes the node binary.
"""

import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PACKET = os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-slotremove")
NODE = os.path.join(REPO, "artifacts", "node", "115", "hl-node")
VERIFIER = os.path.join(REPO, "tools", "node115_lu_slotremove.py")

REMOVE_START = 0x63ACB40
REMOVE_END = 0x63AD582
CALLERS = (0x636359F, 0x6363A6F, 0x63B0847)

INSN_RE = re.compile(r"\s*[0-9a-f]+:\t[0-9a-f ]+\t(\S+)")


def text_off(va):
    return va - 0x1000


def objdump(start, end):
    out = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(start)}",
         f"--stop-address={hex(end)}", NODE],
        capture_output=True, text=True, check=True).stdout
    return out


class SlotRemoveTests(unittest.TestCase):
    def test_exhibits_regenerate(self):
        with open(NODE, "rb") as f:
            data = f.read()
        with open(os.path.join(PACKET, "records.json")) as f:
            records = json.load(f)
        for name, ex in records["exhibits"].items():
            start = int(ex["range"][0], 16)
            end = int(ex["range"][1], 16)
            with open(os.path.join(PACKET, name + ".hex")) as f:
                hexs = "".join(f.read().split())
            self.assertEqual(bytes.fromhex(hexs), data[text_off(start):text_off(end)])
            self.assertEqual(len(bytes.fromhex(hexs)), ex["bytes"])
            with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
                saved = f.read()
            # The objdump header embeds the path passed on the command
            # line, which differs between generation (relative) and this
            # test (absolute); compare from the disassembly body onward.
            def body(text):
                idx = text.find("Disassembly of section")
                return text[idx:] if idx >= 0 else text
            self.assertEqual(body(saved), body(objdump(start, end)))

    def test_fde_bounds(self):
        out = objdump(REMOVE_START, REMOVE_END)
        self.assertEqual(REMOVE_END - REMOVE_START, 2626)
        calls = [l for l in out.splitlines() if re.search(r"\tcall\s", l)]
        rets = [l for l in out.splitlines() if re.search(r"\tret\s*$", l)]
        self.assertEqual(calls, [])
        self.assertEqual(len(rets), 1)
        self.assertIn("63acd43", rets[0])

    def test_key_bytes(self):
        with open(NODE, "rb") as f:
            data = f.read()
        self.assertEqual(data[text_off(REMOVE_START):text_off(REMOVE_START) + 4],
                         bytes.fromhex("f30f1efa"))
        self.assertEqual(data[text_off(0x63ACB5B):text_off(0x63ACB5B) + 2],
                         bytes.fromhex("0f84"))
        self.assertEqual(data[text_off(0x63ACD43)], 0xC3)
        for site in CALLERS:
            off = text_off(site)
            self.assertEqual(data[off], 0xE8)
            rel = struct.unpack("<i", data[off + 1:off + 5])[0]
            self.assertEqual(site + 5 + rel, REMOVE_START)

    def test_manifest_coverage(self):
        with open(os.path.join(PACKET, "MANIFEST.sha256")) as f:
            entries = [l.rstrip("\n") for l in f if l.strip()]
        self.assertEqual(len(entries), 15)
        for line in entries:
            digest, _, path = line.partition("  ")
            self.assertNotEqual(path, "MANIFEST.sha256")
            if path.startswith("../../../"):
                full = os.path.join(REPO, path[9:])
            else:
                full = os.path.join(PACKET, path)
            with open(full, "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest)

    def test_strict_counts(self):
        with open(os.path.join(PACKET, "records.json")) as f:
            records = json.load(f)
        for name, ex in records["exhibits"].items():
            with open(os.path.join(PACKET, name + ".objdump.txt")) as f:
                count = sum(1 for line in f if INSN_RE.match(line))
            self.assertEqual(count, ex["strict"])

    def test_tamper_control(self):
        tmp = tempfile.mkdtemp(prefix="slotremove-tamper-")
        try:
            pkt_copy = os.path.join(tmp, "packet")
            shutil.copytree(PACKET, pkt_copy)
            tools_copy = os.path.join(tmp, "tools")
            os.makedirs(tools_copy)
            shutil.copy(VERIFIER, tools_copy)
            # Corrupt one exhibit hex byte; the verifier must fail.
            hex_path = os.path.join(pkt_copy, "rm_entry.hex")
            with open(hex_path) as f:
                hexs = f.read().strip()
            bad = ("00" if hexs[:2] != "00" else "ff") + hexs[2:]
            with open(hex_path, "w") as f:
                f.write(bad + "\n")
            # Point the verifier copy at the tampered packet by patching
            # its PACKET constant (the copy lives outside the repo tree).
            ver_path = os.path.join(tools_copy, "node115_lu_slotremove.py")
            with open(ver_path) as f:
                src = f.read()
            src = src.replace(
                'os.path.join(REPO, "research", "work-items", "RE-001-node115-lu-slotremove")',
                repr(pkt_copy))
            with open(ver_path, "w") as f:
                f.write(src)
            proc = subprocess.run([sys.executable, ver_path],
                                  capture_output=True, text=True)
            self.assertNotEqual(proc.returncode, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_verifier_exit_zero(self):
        proc = subprocess.run([sys.executable, VERIFIER],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("all checks passed", proc.stdout)

    def test_census_got(self):
        with open(NODE, "rb") as f:
            data = f.read()
        rela_off, rela_size = 0x6BE8, 0x163CC8
        self.assertEqual(rela_size // 0x18, 60723)
        hits = 0
        for i in range(rela_size // 0x18):
            r_add = struct.unpack(
                "<q", data[rela_off + i * 0x18 + 16:rela_off + i * 0x18 + 24])[0]
            if r_add == REMOVE_START:
                hits += 1
        self.assertEqual(hits, 0)

    def test_signum_sites(self):
        out = objdump(REMOVE_START, REMOVE_END)
        setbs = [l for l in out.splitlines() if re.search(r"\tsetb\s", l)]
        self.assertEqual(len(setbs), 20)



class Node115LuSlotremoveExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'node115_lu_slotremove.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.fail(123)
        with self.assertRaises(ValueError):
            tool.text_off(True)
        with self.assertRaises(ValueError):
            tool.text_off(1.5)
        self.assertEqual(tool.text_off(0x2000), 0x1000)
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
