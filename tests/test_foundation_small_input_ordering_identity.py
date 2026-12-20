"""Identity-reader tests for the node #115 RE-011 small-input ordering checker.

Positive controls use the recorded window bytes (172 bytes, digest pinned in
the packet), a synthetic ELF64 image, and the saved packet. Every malformed
spelling the old ad-hoc readers accepted must now raise CheckError.
"""
import copy
import hashlib
import importlib.util
import json
import struct
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / "tools" / "foundation_small_input_ordering.py"
PACKET = ROOT / "research" / "work-items" / "RE-011-node115-small-input-ordering"

spec = importlib.util.spec_from_file_location(
    "foundation_small_input_ordering_identity", CHECKER)
checker = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checker)

WINDOW = bytes.fromhex(
    "488d42ff4839f00f839d0000004839f20f84930000005348c1e6054801fe48c1e205"
    "488d0417eb230f1f8400000000004989fa49890a4d8942084d894a104883c0204883c220"
    "4839f0745d488b084c8b4008483b48e04d89c14c1b48e873df4c8b48104989d3"
    "662e0f1f840000000000420f28441fe0420f284c1ff0420f294c1f10420f29041f"
    "4983fb2074a34d8d53e04a3b4c1fc04c89c34a1b5c1fc84d89d372cd4901faeb8b5bc30f0b")
BASE = checker.WINDOW_START
CALLSITE = bytes.fromhex("e81ed3caff")


def elf(machine=0x3E, etype=3, osabi=0, phentsize=56, flags=5, filesz=0x100,
        memsz=None, align=0x1000, off=0x1000, vaddr=0x400000, extra=None):
    data = bytearray(0x2000)
    data[:4] = b"\x7fELF"
    data[4] = 2
    data[5] = 1
    data[6] = 1
    data[7] = osabi
    struct.pack_into("<HHI", data, 16, etype, machine, 1)
    struct.pack_into("<Q", data, 0x20, 64)
    struct.pack_into("<H", data, 0x34, 64)
    struct.pack_into("<H", data, 0x36, phentsize)
    struct.pack_into("<H", data, 0x38, 2 if extra is not None else 1)
    struct.pack_into("<IIQQQQQQ", data, 64, 1, flags, off, vaddr, vaddr,
                     filesz, filesz if memsz is None else memsz, align)
    if extra is not None:
        struct.pack_into("<IIQQQQQQ", data, 64 + phentsize, 1,
                         extra.get("flags", 5), extra.get("off", 0x1800),
                         extra.get("vaddr", vaddr), extra.get("vaddr", vaddr),
                         extra.get("filesz", 0x100), extra.get("filesz", 0x100),
                         0x1000)
    return bytes(data)


class SmallInputOrderingIdentityTest(unittest.TestCase):
    def assertRejected(self, func):
        with self.assertRaises(checker.CheckError):
            func()

    def test_recorded_window_positive_control(self):
        self.assertEqual(len(WINDOW), 172)
        self.assertEqual(hashlib.sha256(WINDOW).hexdigest(), checker.WINDOW_SHA256)
        derived = checker.inspect_comparison(
            WINDOW, BASE, checker.CMP_VA, checker.SBB_VA, checker.JAE_VA)
        self.assertEqual(derived["operand_width_bits"], 128)
        self.assertEqual(derived["jae_target"], 0x26CE57E)
        self.assertEqual(checker.inspect_back_edge(WINDOW, BASE, checker.BACK_VA),
                         0x26CE5B0)
        self.assertEqual(checker.decode_stride_shift(bytes.fromhex("48c1e605")), 32)
        self.assertEqual(
            checker.validate_stride(WINDOW, BASE, [
                {"va": "0x26ce557", "bytes_hex": "48c1e605"},
                {"va": "0x26ce55e", "bytes_hex": "48c1e205"}]),
            [0x26CE557, 0x26CE55E])

    def test_saved_packet_validates_strictly(self):
        if not (PACKET / "evidence.json").is_file():
            self.skipTest("saved packet not in this checkout")
        evidence, raw = checker.load_evidence(PACKET / "evidence.json")
        derived = checker.validate_evidence(evidence, WINDOW, CALLSITE)
        self.assertEqual(derived["jae_target"], checker.JAE_TARGET)
        checker.verify_manifest(PACKET / "evidence.json", raw)

    def test_canonical_spellings_only(self):
        self.assertEqual(checker.as_int("0x26ce540"), 0x26CE540)
        self.assertEqual(checker.as_int(0x26CE540), 0x26CE540)
        for bad in (True, 1.0, "0X26CE540", " 0x26ce540 ", "+0x26ce540",
                    "0x26_ce540", "-0x1", "26ce540", "0x026ce540", None):
            self.assertRejected(lambda bad=bad: checker.as_int(bad))
        for bad in ("48 3b", "483B", "483", "", 0x483B):
            self.assertRejected(lambda bad=bad: checker.hex_bytes(bad))

    def test_elf_identity(self):
        self.assertEqual(checker.load_segments(elf()), [(0x1000, 0x400000, 0x100)])
        self.assertEqual(
            checker.read_va(elf(), checker.load_segments(elf()), 0x400000, 4),
            b"\x00" * 4)
        for kwargs in ({"machine": 0x28}, {"etype": 1}, {"osabi": 255},
                       {"phentsize": 64}, {"memsz": 0x10},
                       {"filesz": 0x9999, "memsz": 0x9999}, {"off": 0x1001},
                       {"align": 3}, {"extra": {}}):
            self.assertRejected(
                lambda kwargs=kwargs: checker.load_segments(elf(**kwargs)))
        self.assertRejected(lambda: checker.load_segments(elf()[:80]))
        # A writable non-executable load is a legal ELF segment, but the
        # window/caller may never be read from one.
        writable = elf(flags=6)
        self.assertRejected(lambda: checker._read_exec_va(
            writable, checker._segment_records(writable), 0x400000, 4))
        segments = checker.load_segments(elf())
        self.assertRejected(lambda: checker.read_va(elf(), segments, 0x400000, -5))
        self.assertRejected(lambda: checker.read_va(elf(), segments, 0x400000, True))
        self.assertRejected(lambda: checker.read_va(
            elf(), segments + segments, 0x400000, 4))

    def test_comparison_encodings(self):
        def window(cmpb, sbbb, jaeb):
            buf = bytearray(0x100)
            buf[0x10:0x10 + len(cmpb)] = cmpb
            buf[0x20:0x20 + len(sbbb)] = sbbb
            buf[0x30:0x30 + len(jaeb)] = jaeb
            return bytes(buf)

        good = window(bytes.fromhex("483b48e0"), bytes.fromhex("4c1b48e8"),
                      bytes.fromhex("73e0"))
        derived = checker.inspect_comparison(good, 0x1000, 0x1010, 0x1020, 0x1030)
        self.assertEqual(derived["operand_width_bits"], 128)
        bad_windows = [
            # legacy prefix soup / operand-size / LOCK / segment override
            window(bytes.fromhex("f2f36667f064483b48e0"),
                   bytes.fromhex("4c1b48e8"), bytes.fromhex("73e0")),
            # REX separated from its opcode is not a REX
            window(bytes.fromhex("48663b48e0"), bytes.fromhex("4c1b48e8"),
                   bytes.fromhex("73e0")),
            # opcode-only sites with no ModRM
            window(bytes.fromhex("3b"), bytes.fromhex("1b"), bytes.fromhex("73e0")),
            # reversed-direction CMP/SBB forms
            window(bytes.fromhex("483848e0"), bytes.fromhex("4c1848e8"),
                   bytes.fromhex("73e0")),
            # 32-bit operands (no REX.W)
            window(bytes.fromhex("3b48e0"), bytes.fromhex("1b48e8"),
                   bytes.fromhex("73e0")),
            # register operand instead of the recorded memory form
            window(bytes.fromhex("483bf8"), bytes.fromhex("4c1bf8"),
                   bytes.fromhex("73e0")),
            # LOCK-prefixed JAE
            window(bytes.fromhex("483b48e0"), bytes.fromhex("4c1b48e8"),
                   bytes.fromhex("f073e0")),
        ]
        for buf in bad_windows:
            self.assertRejected(
                lambda buf=buf: checker.inspect_comparison(
                    buf, 0x1000, 0x1010, 0x1020, 0x1030))
        # JAE before CMP/SBB is not the recorded order.
        buf = bytearray(0x100)
        buf[0x10:0x12] = bytes.fromhex("73fe")
        buf[0x20:0x24] = bytes.fromhex("483b48e0")
        buf[0x30:0x34] = bytes.fromhex("4c1b48e8")
        self.assertRejected(lambda: checker.inspect_comparison(
            bytes(buf), 0x1000, 0x1020, 0x1030, 0x1010))
        # Truncated displacement at the window end.
        buf = bytearray(0x100)
        buf[0xF0:0xF3] = bytes.fromhex("483b48")
        self.assertRejected(lambda: checker.inspect_comparison(
            bytes(buf), 0x1000, 0x10F0, 0x1020, 0x1030))

    def test_back_edge_is_jb_only(self):
        for opcode in (0x73, 0x74, 0x75, 0x7C, 0xEB):
            buf = bytearray(0x100)
            buf[0x50] = opcode
            buf[0x51] = 0xFC
            self.assertRejected(
                lambda buf=bytes(buf): checker.inspect_back_edge(buf, 0x1000, 0x1050))
        buf = bytearray(0x100)
        buf[0x50:0x52] = bytes.fromhex("72fc")
        self.assertEqual(checker.inspect_back_edge(bytes(buf), 0x1000, 0x1050), 0x104E)

    def test_site_lists_sorted_unique_exact(self):
        stride = [{"va": "0x26ce557", "bytes_hex": "48c1e605"}]
        self.assertRejected(lambda: checker.validate_stride(
            WINDOW, BASE, stride + stride))
        self.assertRejected(lambda: checker.validate_stride(
            WINDOW, BASE, [{"va": "0x26ce557", "bytes_hex": "48C1E605"}]))
        self.assertRejected(lambda: checker.validate_stride(
            WINDOW, BASE, [{"va": "0x26ce557", "bytes_hex": "48c1e605", "junk": 1}]))
        self.assertRejected(lambda: checker.validate_record_sites(WINDOW, BASE, [
            {"va": "0x26ce570", "bytes_hex": "", "kind": "read"}]))
        self.assertRejected(lambda: checker.validate_record_sites(WINDOW, BASE, [
            {"va": "0x26ce570", "bytes_hex": "4989fa", "kind": "read"},
            {"va": "0x26ce571", "bytes_hex": "89fa49", "kind": "write"}]))
        self.assertRejected(
            lambda: checker.decode_stride_shift([0x48, 0xC1, 0xE6, 0x05]))

    def test_model_limbs_exact(self):
        self.assertEqual(checker.compare_u128(1, 0, 0, (1 << 64) - 1), 1)
        self.assertEqual(
            checker.stable_insertion_order(
                [[0, 5, "a"], [0, 3, "b"], [0, 5, "c"]]),
            ["b", "a", "c"])
        for args in ((-1, 0, 0, 0), (1 << 64, 0, 0, 0), (True, 0, 0, 0),
                     (0.5, 0, 0, 0)):
            self.assertRejected(lambda args=args: checker.compare_u128(*args))
        self.assertRejected(lambda: checker.stable_insertion_order(
            [[-1, 0, "a"], [0, 1 << 70, "a"]]))
        self.assertRejected(lambda: checker.stable_insertion_order(
            [[0, 1, "a"], [0, 2, "a"]]))

    def test_strict_json_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            packet = Path(tmp)
            (packet / "README.md").write_text("readme\n", encoding="utf-8")
            evidence = packet / "evidence.json"
            for text in ('{"a": 1, "a": 2}', '{"a": NaN}', '{"a": 1.0}',
                         '{"a": Infinity}'):
                evidence.write_text(text, encoding="utf-8")
                self.assertRejected(lambda: checker.load_evidence(evidence))
            evidence.write_text('{"a": 1}\n', encoding="utf-8")
            _parsed, raw = checker.load_evidence(evidence)
            manifest = "%s  README.md\n%s  evidence.json\n" % (
                hashlib.sha256(b"readme\n").hexdigest(),
                hashlib.sha256(raw).hexdigest())
            (packet / "MANIFEST.sha256").write_text(manifest, encoding="utf-8")
            checker.verify_manifest(evidence, raw)
            (packet / "README.md").write_text("tampered\n", encoding="utf-8")
            self.assertRejected(lambda: checker.verify_manifest(evidence, raw))

    def test_evidence_tamper_controls(self):
        if not (PACKET / "evidence.json").is_file():
            self.skipTest("saved packet not in this checkout")
        evidence, _raw = checker.load_evidence(PACKET / "evidence.json")

        def tampered(mutate):
            record = copy.deepcopy(evidence)
            mutate(record)
            return lambda: checker.validate_evidence(record, WINDOW, CALLSITE)

        self.assertRejected(tampered(lambda r: r.update(extra=1)))
        self.assertRejected(tampered(
            lambda r: r["target"].update(size=float(checker.TARGET_SIZE))))
        self.assertRejected(tampered(
            lambda r: r["target"].update(release="node #116")))
        self.assertRejected(tampered(
            lambda r: r["comparison"]["cmp"].update(bytes_hex="483B48E0")))
        self.assertRejected(tampered(
            lambda r: r["comparison"].update(operand_width_bits=64)))
        self.assertRejected(tampered(
            lambda r: r["stride"]["sites"].append(
                dict(r["stride"]["sites"][0]))))
        self.assertRejected(tampered(
            lambda r: r["records"]["sites"][0].update(kind="read")))
        self.assertRejected(tampered(
            lambda r: r["model"]["pairs"].pop()))
        self.assertRejected(tampered(
            lambda r: r["model"]["stability"].update(
                order=["a", "b", "c", "d", "e"])))
        self.assertRejected(tampered(lambda r: r.update(limits="shorter")))


if __name__ == "__main__":
    unittest.main()
