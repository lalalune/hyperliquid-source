import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import sys
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import cache_readback_static as readback  # noqa: E402


PACKET = ROOT / "research" / "work-items" / "RE-002-node115-cache-readback"


def sec(name=".text", typ=1, flags=6, address=0x1000, offset=0, size=0):
    return {"name": name, "type": typ, "flags": flags,
            "address": address, "offset": offset, "size": size}


def insn(va, text, size=3):
    return readback.Insn(va, b"\x90" * size, text)


class IdentityTest(unittest.TestCase):
    def test_hx_and_image_identity(self):
        self.assertEqual(readback.hx(0x64DFA60), "0x64dfa60")
        for bad in (True, -1, 1.5, "16", 1 << 64, None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                readback.hx(bad)
        for bad in ("x" * 100, [0] * 100, None, 42):
            with self.subTest(bad=type(bad)), self.assertRaises(ValueError):
                readback.sections(bad)
        data = Path("/bin/ls").read_bytes()
        secs = readback.sections(bytearray(data))  # preserved spelling
        self.assertIn(".text", [s["name"] for s in secs])
        # truncated / non-string-table / bad name offset spellings
        for mutate in (
                lambda b: b.__setitem__(6, 2),
                lambda b: struct.pack_into("<H", b, 62, 999),
                lambda b: struct.pack_into("<Q", b, 40, 10)):
            changed = bytearray(data)
            mutate(changed)
            with self.assertRaises(ValueError):
                readback.sections(bytes(changed))

    def test_relocation_and_census_identity(self):
        data = struct.pack("<QQq", readback.SLOT_PTR, 8,
                           readback.CACHE_BASE)
        rela = sec(".rela.dyn", typ=4, flags=2, size=24)
        self.assertEqual(readback.relocations(data, [rela]),
                         [(readback.SLOT_PTR, 8, readback.CACHE_BASE)])
        subset = {"name": ".rela.dyn", "offset": 0, "size": 24}
        self.assertEqual(len(readback.relocations(data, [subset])), 1)
        bad_cases = [
            (data, [sec(".text")]),
            (data, [dict(rela, size=23)]),
            (data, [dict(rela, offset=-24)]),
            (data, [dict(rela, size=True)]),
            (data, [dict(rela, offset="0")]),
            (data, [dict(rela, extra=1)]),
            (data, [rela, dict(rela)]),
            (data * 2, [dict(rela, size=48)]),  # duplicate offset
            ("x" * 24, [rela]),
        ]
        for blob, secs in bad_cases:
            with self.subTest(secs=secs), self.assertRaises(ValueError):
                readback.relocations(blob, secs)
        # synthetic census positives
        base = 0x1000
        blob = bytearray(64)
        blob[0] = 0x05
        struct.pack_into("<i", blob, 1, readback.SLOT_PTR - (base + 5))
        blob[16:24] = struct.pack("<Q", readback.SLOT_REFRESH)
        blob[32] = 0xE8
        struct.pack_into("<i", blob, 33, 0x2000 - (base + 37))
        text = sec(size=64)
        sites, _neighbours = readback.rip_census(bytes(blob), [text])
        self.assertEqual([(s["modrm_va"], s["kind"]) for s in sites],
                         [(base, "slot_ptr")])
        self.assertEqual(readback.movabs_census(bytes(blob), [text]),
                         [{"va": base + 16,
                           "value": readback.SLOT_REFRESH}])
        self.assertEqual(
            readback.direct_call_census(bytes(blob), [text], 0x2000),
            [base + 32])
        for call in (
                lambda: readback.rip_census(bytes(blob),
                                            [dict(text, flags=True)]),
                lambda: readback.rip_census("x" * 64, [text]),
                lambda: readback.rip_census(bytes(blob),
                                            [dict(text, offset=999)]),
                lambda: readback.movabs_census(
                    bytes(blob), [dict(text, address=-64)]),
                lambda: readback.direct_call_census(
                    bytes(blob), [text], True),
                lambda: readback.direct_call_census(
                    bytes(blob), [text], -1)):
            with self.assertRaises(ValueError):
                call()

    def test_snapshot_identity_and_real_elf(self):
        for call in (
                lambda: readback.readelf_frames(123),
                lambda: readback.readelf_frames("/nonexistent/x"),
                lambda: readback.disassemble("/bin/ls", True, 0x5000),
                lambda: readback.disassemble("/bin/ls", 0x5000, 0x5000),
                lambda: readback.disassemble("/bin/ls", 0x6000, 0x5000),
                lambda: readback.disassemble(123, 0x4000, 0x5000)):
            with self.assertRaises(ValueError):
                call()
        if not (shutil.which("readelf") and shutil.which("objdump")):
            self.skipTest("GNU tools unavailable")
        ranges, lines = readback.readelf_frames(Path("/bin/ls"))
        self.assertTrue(ranges)
        self.assertEqual(ranges, sorted(ranges))
        self.assertEqual(set(lines), set(ranges))
        lo, hi = ranges[0]
        _export, insns = readback.disassemble(Path("/bin/ls"), lo, hi)
        self.assertEqual(insns[0].va, lo)
        self.assertTrue(all(lo <= i.va < i.end <= hi for i in insns))

    def test_operand_identity(self):
        self.assertEqual(readback.split_operands("rax,QWORD PTR [rbx]"),
                         ["rax", "QWORD PTR [rbx]"])
        self.assertEqual(readback.split_operands(""), [])
        for bad in ("rax,[rbx", "rax,,rbx", "rax,", ",rax", None,
                    "rax,[rbx,[rcx]]", " rax"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                readback.split_operands(bad)
        self.assertEqual(
            readback.parse_memory("QWORD PTR [rax+rax*1+0x0]"),
            {"size": 64, "base": "rax", "index": "rax", "disp": 0})
        self.assertEqual(
            readback.parse_memory("[rip+0xfffffffffa8772ef]")["base"],
            "rip")
        self.assertIsNone(readback.parse_memory("xmm0"))
        for bad in ("QWORD PTR [rax+rbx*3]", "[rax+rbx+rcx]",
                    "[rip+rax]", "[rax+0x10000000000000000]", "[]",
                    "[RAX]", "[rax+rsp*2]", "[rax+0x10+0x20]",
                    "QWORD PTR [rax + 0x10]", "[rax-0x10-0x20]"):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                readback.parse_memory(bad)
        self.assertEqual(readback.parse_operand("eax"),
                         ("reg", "rax", 32, "eax"))
        self.assertEqual(readback.parse_operand("-0x1"), ("imm", -1))
        self.assertEqual(readback.parse_operand("xmm0"),
                         ("other", "xmm0"))
        for bad in ("", "0x10000000000000000", " rax", None):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                readback.parse_operand(bad)

    def test_insn_identity(self):
        good = insn(0x1000, "mov    rax,QWORD PTR [rip+0x0] # 64dfa60")
        self.assertEqual(good.mnemonic, "mov")
        self.assertEqual(good.comment_target(), readback.SLOT_PTR)
        self.assertIsNone(insn(0x1000, "ret").comment_target())
        for args in ((True, b"\x90", "ret"), (-1, b"\x90", "ret"),
                     (0x1000, "ab", "ret"), (0x1000, b"", "ret"),
                     (0x1000, b"\x90" * 16, "ret"),
                     (0x1000, b"\x90", ""), (0x1000, b"\x90", "RET"),
                     (0x1000, b"\x90", "mov rax,,rbx"),
                     (0x1000, b"\x90", None)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                readback.Insn(*args)
        with self.assertRaises(ValueError):
            insn(0x1000, "mov rax,rbx # ABCDEF").comment_target()

    def test_value_and_mapped_bits_identity(self):
        self.assertEqual(readback.word_value("C0", 32),
                         ("C0", 0, 0, (1 << 32) - 1))
        self.assertEqual(readback.word_value("A", None)[3],
                         readback.FULL64)
        for args in (("ZZ", 32), ("C0", True), ("C0", 65),
                     ("C0", -8), (None, 32)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                readback.word_value(*args)
        value = readback.word_value("C0", None)
        self.assertEqual(readback.mapped_bits(value, 0x200, 32), [9])
        self.assertEqual(readback.mapped_bits(value, -1, 8),
                         list(range(8)))
        for args in ((value, 1, True), (value, 1, 24),
                     (("C0", 0, True, True), 1, 64),
                     (("ZZ", 0, 0, 1), 1, 64), (value, "1", 64),
                     (("PTR", 0, 1, readback.FULL64), 1, 64)):
            with self.subTest(args=args), self.assertRaises(ValueError):
                readback.mapped_bits(*args)

    def synthetic_body(self):
        return [
            insn(0x1000, "mov rax,QWORD PTR [rip+0x0] # 64dfa60", 7),
            insn(0x1007, "mov rax,QWORD PTR [rax]", 3),
            insn(0x100A, "test eax,0x200", 5),
            insn(0x100F, "ret", 1),
        ]

    def test_track_fde_synthetic_and_identity(self):
        record = readback.track_fde(self.synthetic_body(),
                                    (0x1000, 0x1010))
        self.assertEqual(record["words_read"], ["C0"])
        self.assertEqual(record["bits_tested"], {"C0": [9]})
        self.assertEqual(record["slot_load_sites"], ["0x1000"])
        body = self.synthetic_body()
        for insns, fde in (([], (0x1000, 0x1010)),
                           (body, (0x1010, 0x1000)),
                           (body, [0x1000, 0x1010]),
                           (body, (True, 0x1010)),
                           (list(reversed(body)), (0x1000, 0x1010)),
                           (body[1:], (0x1000, 0x1010)),
                           (body, (0x1000, 0x1005)),
                           (["x"], (0x1000, 0x1010))):
            with self.subTest(fde=fde), self.assertRaises(ValueError):
                readback.track_fde(insns, fde)
        with self.assertRaises(ValueError):
            readback.build_blocks([], (0, 1))

    def test_tracker_state_identity(self):
        tracker = readback.Tracker((0x1000, 0x1010))
        tracker.note(0x1000, "mask_test", readback.word_value("C0", None),
                     bits=[9])
        self.assertEqual(tracker.events[0]["bits"], [9])
        for call in (
                lambda: readback.Tracker([0x1000, 0x1010]),
                lambda: tracker.note(True, "x", None),
                lambda: tracker.note(0x1000, "Bad Kind", None),
                lambda: tracker.note(0x1000, "x", ("ZZ",)),
                lambda: tracker.note(0x1000, "x", None, bits=[True]),
                lambda: readback.Tracker.join({"rax": {("ZZ", 0, 0, 1)}},
                                              {}),
                lambda: readback.Tracker.join({"bogus": frozenset()}, {}),
                lambda: tracker.run_block([], {"rax": {("C0", 0, 0, True)}},
                                          True),
                lambda: tracker.run_block([], {}, 1),
                lambda: tracker.run_block("x", {}, True)):
            with self.assertRaises(ValueError):
                call()
        # widening join is preserved: >4 possibilities drop to untracked
        many = frozenset(("C0", 0, i, 1) for i in range(5))
        self.assertEqual(
            readback.Tracker.join({"rax": frozenset()},
                                  {"rax": many})["rax"], frozenset())

    def test_body_sha256_identity(self):
        data = Path("/bin/ls").read_bytes()
        secs = readback.sections(data)
        text = next(s for s in secs if s["name"] == ".text")
        lo = text["address"]
        digest = readback.body_sha256(data, secs, lo, lo + 16)
        off = text["offset"]
        self.assertEqual(digest,
                         hashlib.sha256(data[off:off + 16]).hexdigest())
        subset = [{"name": ".text", "address": lo,
                   "offset": off, "size": text["size"]}]
        self.assertEqual(readback.body_sha256(bytearray(data), subset,
                                              lo, lo + 16), digest)
        for args in ((data, secs, 0, 10), (data, secs, lo + 10, lo),
                     (data, secs, True, lo + 1),
                     (data, [sec(".data")], lo, lo + 1),
                     ("x", secs, lo, lo + 1)):
            with self.assertRaises(ValueError):
                readback.body_sha256(*args)

    def test_frozen_tables_and_survey_flag(self):
        body = self.synthetic_body()
        with mock.patch.object(readback, "DRIVERS", {"bogus": "x"}):
            with self.assertRaisesRegex(ValueError, "driver"):
                readback.track_fde(body, (0x1000, 0x1010))
        with mock.patch.object(readback, "WORD_VAS", (1, 2, 3)):
            with self.assertRaisesRegex(ValueError, "word"):
                readback.track_fde(body, (0x1000, 0x1010))
        with mock.patch.dict(os.environ, {"CRB_SURVEY": "yes"}):
            with self.assertRaisesRegex(ValueError, "CRB_SURVEY"):
                readback.analyse(b"")
        with self.assertRaises(ValueError):
            readback.analyse(bytearray(b"x" * 100))

    def test_authenticate_generate_main_identity(self):
        with self.assertRaisesRegex(ValueError, "exact bytes"):
            readback.authenticate(bytearray(readback.SIZE))
        with self.assertRaises(ValueError):
            readback.authenticate(bytes(1000))
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "file"
            existing.write_text("x")
            with self.assertRaisesRegex(ValueError, "output"):
                readback.generate(Path(__file__), existing)
            with self.assertRaisesRegex(ValueError, "binary"):
                readback.generate(123, Path(tmp) / "out")
            with self.assertRaisesRegex(ValueError, "binary"):
                readback.generate(Path(tmp) / "missing",
                                  Path(tmp) / "out")
        for argv in ([123], "--binary", [b"--binary"]):
            with self.subTest(argv=argv), \
                    self.assertRaisesRegex(ValueError, "argv"):
                readback.main(argv)
        # exact JSON writer: no NaN / tuple / int-key / cyclic spellings
        self.assertEqual(readback._render_json({"a": [1, None, True]}),
                         '{\n  "a": [\n    1,\n    null,\n    true\n  ]\n}\n')
        cyclic = []
        cyclic.append(cyclic)
        for bad in ({"a": float("nan")}, {"a": (1,)}, {1: "x"}, cyclic):
            with self.assertRaises(ValueError):
                readback._render_json(bad)

    def test_packet_controls(self):
        manifest = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split()
            manifest[name] = digest
            self.assertEqual(
                hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                digest, name)
        raw = (PACKET / "records.json").read_bytes()
        records = json.loads(raw)
        self.assertEqual(raw.decode(),
                         json.dumps(records, indent=2) + "\n")
        self.assertEqual(records["target_sha256"], readback.SHA256)
        self.assertEqual(records["target_size"], readback.SIZE)
        self.assertEqual(records["summary"]["owner_fdes"], 104)
        self.assertEqual(records["summary"]["consumers"], 102)
        self.assertEqual(records["census"]["candidate_sites"], 246)
        self.assertEqual(records["census"]["validated_sites"], 246)
        self.assertEqual(sorted(records["drivers"]),
                         ["C010", "C011", "C014", "C015", "C019",
                          "C025", "C09"])
        frame_ranges = []
        for line in (PACKET / "frames.txt").read_text().splitlines():
            m = re.search(r"pc=([0-9a-f]+)\.\.([0-9a-f]+)$", line)
            self.assertIsNotNone(m, line)
            frame_ranges.append((int(m.group(1), 16),
                                 int(m.group(2), 16)))
        record_ranges = sorted(
            tuple(int(x, 16) for x in row["range"].split(".."))
            for row in records["consumers"]
            + [records["publisher"], records["selector"]])
        self.assertEqual(sorted(frame_ranges), record_ranges)

    def test_packet_track_recompute(self):
        records = json.loads((PACKET / "records.json").read_text())
        insns = []
        for line in (PACKET / "consumers.objdump.txt") \
                .read_text().splitlines():
            m = readback.INSN_LINE.match(line)
            if m and m.group(3):
                insns.append(readback.Insn(
                    int(m.group(1), 16),
                    bytes.fromhex(m.group(2).replace(" ", "")),
                    m.group(3)))
        self.assertEqual(len(insns), 15900)
        for row in records["consumers"] + [records["publisher"],
                                           records["selector"]]:
            lo, hi = (int(x, 16) for x in row["range"].split(".."))
            got = readback.track_fde(
                [i for i in insns if lo <= i.va < hi], (lo, hi))
            self.assertEqual(got, {k: row[k] for k in got},
                             row["range"])


if __name__ == "__main__":
    unittest.main()
