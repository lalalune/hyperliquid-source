"""RE-001-node115-instruction-form-census: decode node #115 again and hold the statements of its README."""
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-instruction-form-census"
spec = importlib.util.spec_from_file_location("instruction_form_census", PACKET / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)



def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip():
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries

class InstructionFormCensus(unittest.TestCase):
    def test_manifest_pins_every_packet_file(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_the_census_holds(self):
        saved = json.loads((PACKET / "census.json").read_text())
        self.assertEqual(census.report(census.NODE.read_bytes()), saved)
        self.assertEqual({form: v["count"] for form, v in saved["unusual_forms"].items()},
                         {"displacement of four bytes that fits in one": 39, "repeated prefix": 18})
        self.assertEqual(saved["longest_instruction"], 15)
        self.assertEqual(saved["extent_bytes"] + saved["gap_padding_bytes"] + saved["gap_code_bytes"] + saved["undecoded_bytes"],
                         saved["executable_bytes"])
        wide = [n for form, n in saved["double_shift_counts"].items() if form[5:].isdigit() and int(form[5:]) >= 32]
        self.assertEqual(sum(wide), 513)

    def test_unusual_forms_are_recognized(self):
        cases = {"f2f30fbdc0": "both f2 and f3", "66eb00": "66 near branch, no rex.w", "6648e900000000": "66 near branch, with rex.w",
                 "66f30fbdc0": "66 with f2 or f3", "678b00": "67", "66669090": None, "66668b00": "repeated prefix"}
        for code, form in cases.items():
            raw = bytes.fromhex(code)
            name, text = ("nop", "") if form is None else ("mov", "eax, dword ptr [rax]")
            self.assertEqual(census.forms(raw, name, text)[1], [form] if form else [], code)
        wide, base = "displacement of four bytes that fits in one", "rip-relative operand with rex.b"
        operands = {"498d0500000000": base, "488d0500000000": None, "48898028000000": wide, "48898080000000": None, "48894028": None,
                    "48898424f8ffffff": wide, "48898424f8feffff": None, "c4c17a6f0500000000": base, "c4e17a6f0500000000": None,
                    "c5fa6f8010000000": wide, "62f17c48108010000000": wide, "0f1f8000000000": None, "a100000000": None}
        for code, form in operands.items():
            name = "nop" if code.startswith("0f1f") else "mov"
            self.assertEqual(census.operand_forms(bytes.fromhex(code), name, "eax, dword ptr [rax]"), [form] if form else [], code)
        counted = census.Census()
        counted.add(0, bytes.fromhex("90" "4190" "4990" "664190" "4890" "4191"))
        self.assertEqual([at for at, _ in counted.forms["90 with rex.b"]], [1, 3, 5])
        counted.add(0, bytes.fromhex("0f6fc1" "660f6fc1" "0fd7c1" "660fd7c1"))
        self.assertEqual([at for at, _ in counted.forms["mmx register"]], [0, 7])
        counted.add(0, bytes.fromhex("8dc1"))  # lea with a register source
        self.assertEqual(counted.undecoded[:1], [0])
        self.assertEqual(census.forms(bytes.fromhex("f001c8"), "lock add", "eax, ecx")[1], ["lock without a lockable memory destination"])
        self.assertEqual(census.forms(bytes.fromhex("f00108"), "lock add", "dword ptr [rax], ecx")[1], [])


if __name__ == "__main__":
    unittest.main()
