import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
TOOLS = ROOT / "tools"
sys.path.insert(0, str(TOOLS))

import dispatcher_4000_exit_static as vexit  # noqa: E402


TARGET = ROOT / "artifacts" / "node" / "115" / "hl-node"
PACKET = (
    ROOT
    / "research"
    / "work-items"
    / "RE-002-node115-dispatcher-4000-exit"
)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def mutate(data, virtual_address, replacement):
    changed = bytearray(data)
    offset = vexit.va_to_offset(vexit.sections(data), virtual_address)
    changed[offset] = replacement
    return bytes(changed)


def retained_records():
    return json.loads((PACKET / "records.json").read_text(encoding="utf-8"))


class AuthenticatedDispatcher4000ExitTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.capture = TARGET.read_bytes()
        if len(cls.capture) != 105896032 or \
                hashlib.sha256(cls.capture).hexdigest() != SHA:
            raise AssertionError("target is not the pinned node115 capture")
        cls.report, _f, _t, _d = vexit.analyse(cls.capture)

    def test_packet_regeneration_matches_retained_outputs(self):
        with tempfile.TemporaryDirectory() as temporary:
            out = Path(temporary) / "packet"
            vexit.generate(TARGET, out)
            for name in ("records.json", "frames.txt",
                         "targets.objdump.txt",
                         "dispatcher.objdump.txt"):
                self.assertEqual(
                    (out / name).read_bytes(),
                    (PACKET / name).read_bytes(),
                    f"regenerated {name} differs from the retained packet")

    def test_body_identity(self):
        trace = self.report["trace"]
        self.assertEqual(trace["body"], "0x5bbb030..0x5bbb62a")
        self.assertEqual(trace["bytes"], 1530)
        self.assertEqual(trace["insns"], 301)
        self.assertEqual(
            trace["sha256"],
            "c04bc82ee291c06eb8e65fe73d86dd880a11f4ff06aec15c62956a579b916892")
        self.assertEqual(trace["calls"], 0)
        retained = retained_records()
        self.assertEqual(retained["trace"]["sha256"], trace["sha256"])

    def test_trace_names_the_chacha_block_function(self):
        trace = self.report["trace"]
        self.assertEqual(
            trace["branches"],
            [{"site": "0x5bbb084", "kind": "je", "target": "0x5bbb503"},
             {"site": "0x5bbb4ad", "kind": "jne", "target": "0x5bbb100"},
             {"site": "0x5bbb501", "kind": "jmp", "target": "0x5bbb55b"}])
        consts = {c["address"]: c for c in trace["constants"]}
        self.assertEqual(
            sorted(consts),
            ["0x4519c0", "0x452ec0", "0x4531c0", "0x456c50"])
        self.assertEqual(consts["0x4519c0"]["ascii"], "expand 32-byte k")
        self.assertEqual(
            consts["0x456c50"]["bytes"],
            "caf0e0c2dcc84066645ac4f2e8ca40d6")
        self.assertEqual(
            trace["input"]["counter_load"], "0x5bbb03d")
        loop = trace["round_loop"]
        self.assertEqual(loop["head"], "0x5bbb100")
        self.assertEqual(loop["back_edge"], "0x5bbb4ad")
        self.assertEqual(loop["insns"], 189)
        self.assertEqual(loop["rotations"]["pshufb"], 16)
        self.assertEqual(loop["rotations"]["paddd"], 32)
        self.assertEqual(loop["rotations"]["pxor"], 32)
        epi = trace["epilogue"]
        self.assertEqual(epi["output_bytes"], 256)
        self.assertEqual(len(epi["output_stores"]), 16)
        self.assertEqual(epi["counter_writeback_site"], "0x5bbb572")
        self.assertEqual(epi["feed_forward_adds"], 12)
        self.assertEqual(
            self.report["operation"]["name"],
            "ChaCha block function (AVX / VEX-encoded form): "
            "four blocks in parallel with feed-forward, the "
            "state's 64-bit counter advanced by 4")

    def test_not_wider_vector_same_contract_as_f2(self):
        trace = self.report["trace"]
        enc = trace["encoding"]
        self.assertEqual(enc["ymm_operands"], 0)
        self.assertEqual(enc["vector_width_bits"], 128)
        self.assertEqual(enc["vzeroupper_site"], "0x5bbb622")
        self.assertGreater(enc["vex_prefixed_insns"], 250)
        f2 = self.report["comparison_f2"]
        self.assertEqual(f2["body"], "0x5bba120..0x5bba7fe")
        self.assertEqual(f2["bytes"], 1758)
        self.assertEqual(f2["insns"], 340)
        self.assertEqual(f2["vex_prefixed_insns"], 0)
        # The round-loop rotation census is identical.
        self.assertEqual(trace["round_loop"]["rotations"],
                         f2["round_loop"]["rotations"])
        self.assertEqual(f2["round_loop"]["insns"], 217)
        # The epilogue contract points coincide.
        self.assertEqual(trace["epilogue"]["output_stores"],
                         f2["epilogue"]["output_stores"])
        self.assertEqual(trace["epilogue"]["output_bytes"],
                         f2["epilogue"]["output_bytes"])
        self.assertEqual(trace["epilogue"]["feed_forward_adds"],
                         f2["epilogue"]["feed_forward_adds"])
        self.assertEqual(
            self.report["comparison"]["verdict"],
            "same-operation-avx-form")
        self.assertFalse(self.report["summary"]["wider_vector"])

    def test_dispatcher_selection(self):
        disp = self.report["dispatcher"]
        self.assertEqual(disp["body"], "0x5bba800..0x5bbb030")
        self.assertEqual(disp["feature_slot"], "0x64dfa60")
        self.assertEqual(
            disp["bit_tests"]["0x4000"],
            ["0x5bba835", "0x5bbafad"])
        self.assertEqual(
            disp["exits"],
            [{"site": "0x5bbaf92", "target": "0x5bbb630"},
             {"site": "0x5bbafc5", "target": "0x5bbb030"},
             {"site": "0x5bbaff8", "target": "0x5bb9a60"},
             {"site": "0x5bbb02b", "target": "0x5bba120"}])
        self.assertEqual(disp["exit_4000"]["jump_site"], "0x5bbafc5")
        self.assertEqual(disp["exit_4000"]["target"], "0x5bbb030")
        self.assertEqual(disp["exit_4000"]["block"], "0x5bbafb8")

    def test_direct_transfers_are_exactly_the_exit_jump(self):
        transfers = self.report["direct_transfers"]
        self.assertEqual(transfers["validated_direct_calls"], [])
        self.assertEqual(
            transfers["validated_direct_jumps"], ["0x5bbafc5"])

    def test_authenticate_rejects_wrong_capture(self):
        with self.assertRaises(ValueError):
            vexit.authenticate(self.capture[:-1])
        changed = mutate(self.capture, 0x5BBB030, 0x90)
        with self.assertRaises(ValueError):
            vexit.authenticate(changed)

    def test_traced_body_byte_mutation_fails_closed(self):
        changed = mutate(self.capture, 0x5BBB030 + 40, 0x90)
        with self.assertRaises(ValueError):
            vexit.analyse(changed)

    def test_sigma_byte_mutation_fails_closed(self):
        changed = mutate(self.capture, 0x4519C0, ord("x"))
        with self.assertRaises(ValueError):
            vexit.analyse(changed)

    def test_f2_body_byte_mutation_fails_closed(self):
        changed = mutate(self.capture, 0x5BBA120 + 40, 0x90)
        with self.assertRaises(ValueError):
            vexit.analyse(changed)

    def test_dispatcher_exit_byte_mutation_fails_closed(self):
        # The low byte of the 0x4000 exit jump's rel32 at
        # 0x5bbafc5: retargeting it breaks the exit pins.
        changed = mutate(self.capture, 0x5BBAFC5 + 1, 0x00)
        with self.assertRaises(ValueError):
            vexit.analyse(changed)


class AsciiDigitOperandTest(unittest.TestCase):
    def test_non_ascii_digits_are_not_immediates(self):
        self.assertIsNone(vexit.parse_memory("[rax+\uff14\uff12]"))
        self.assertIsNone(vexit.parse_memory("[rax+0x\uff14\uff12]"))
        self.assertIsNone(vexit.parse_memory("[rax+\u00b2]"))
        self.assertIsNone(vexit.parse_memory("[rax+0xzz]"))
        self.assertEqual(vexit.parse_operand("\uff14\uff12"),
                         ("other", "\uff14\uff12"))
        self.assertEqual(vexit.parse_operand("0x\uff14\uff12"),
                         ("other", "0x\uff14\uff12"))
        self.assertEqual(vexit.parse_operand("0xzz"), ("other", "0xzz"))

    def test_ascii_immediates_still_parse(self):
        self.assertEqual(vexit.parse_memory("[rax+42]")["disp"], 42)
        self.assertEqual(vexit.parse_memory("[rax-0x2a]")["disp"], -42)
        self.assertEqual(vexit.parse_operand("-42"), ("imm", -42))
        self.assertEqual(vexit.parse_operand("0x2a"), ("imm", 42))
        self.assertEqual(vexit.parse_operand("-0x2A"), ("imm", -42))



import ast as _ast
from pathlib import Path as _Path
import struct as _struct
import unittest as _ut


class _B(bytes):
    pass


class _I(int):
    pass


def _elf():
    data = bytearray(64 + 64 + 16)
    data[:6] = b"\x7fELF\x02\x01"
    _struct.pack_into("<Q", data, 40, 64)
    _struct.pack_into("<HHH", data, 58, 64, 1, 0)
    _struct.pack_into("<IIQQQQ", data, 64, 1, 3, 0, 0, 128, 11)
    data[128:139] = b"\x00.shstrtab\x00"
    return bytes(data)


def _load_helpers():
    # Extract the helpers by AST: importing the verifier may run it
    # against the materialised hl-node artifact.
    src = (_Path(__file__).resolve().parents[1] / "tools" / "dispatcher_4000_exit_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name in ("sections", "hx",)]
    assert len(nodes) == 2
    ns = {"struct": _struct}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "dispatcher_4000_exit_static.py", "exec"), ns)
    return ns


class SectionsHxExactTests(_ut.TestCase):
    def test_sections_hx_exact(self):
        ns = _load_helpers()
        for args in [bytearray(_elf()), _B(_elf())]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["sections"](args)
        ns["sections"](_elf())
        for args in [True, _I(5)]:
            with self.assertRaisesRegex(ValueError, "exact"):
                ns["hx"](args)
        self.assertTrue(ns["hx"](5).endswith("5"))


class _D(dict):
    pass


def _load_va_to_offset():
    src = (_Path(__file__).resolve().parents[1] / "tools" / "dispatcher_4000_exit_static.py").read_text()
    tree = _ast.parse(src)
    nodes = [n for n in tree.body
             if isinstance(n, _ast.FunctionDef) and n.name == "va_to_offset"]
    assert len(nodes) == 1
    ns = {}
    exec(compile(_ast.Module(body=nodes, type_ignores=[]), "dispatcher_4000_exit_static.py", "exec"), ns)
    return ns["va_to_offset"]


class VaToOffsetExactTests(_ut.TestCase):
    def test_va_to_offset_exact(self):
        va_to_offset = _load_va_to_offset()
        sec = {"name": ".text", "type": 1, "flags": 0,
               "address": 0x1000, "offset": 0x200, "size": 0x100}
        low = {**sec, "address": 1}
        bad = [
            ([low], True, 1), ([sec], _I(0x1000), 1),
            ([sec], float(0x1000), 1), ([sec], 0x1000, True),
            ([sec], 0x1000, _I(16)), ([sec], 0x1100, -16),
            ([sec], 0x1100, 0), ((sec,), 0x1000, 1),
            ([_D(sec)], 0x1000, 1),
            ([{**sec, "address": float(0x1000)}], 0x1000, 1),
            ([{**sec, "size": True}], 0x1000, 1),
            ([{**sec, "type": _I(1)}], 0x1000, 1),
            ([{**sec, "address": 2 ** 64 - 16, "size": 32}],
             2 ** 64 - 16, 32),
            ([sec], 2 ** 64 - 8, 16), ([sec], -1, 1),
        ]
        for args in bad:
            with self.assertRaisesRegex(ValueError, "exact"):
                va_to_offset(*args)
        self.assertEqual(va_to_offset([sec], 0x1000, 16), 0x200)
        self.assertEqual(va_to_offset([sec], 0x10FF, 1), 0x2FF)
        with self.assertRaisesRegex(ValueError, "no file-backed"):
            va_to_offset([sec], 0x1100, 1)


if __name__ == "__main__":
    unittest.main()


class OutputAliasTests(unittest.TestCase):
    def test_report_name_aliased_to_binary_refuses(self):
        # A report name hardlinked/symlinked to the pinned
        # binary (or the binary filed under a report name)
        # would be truncated by the report write. Refusal
        # lands before identity reading or any output write,
        # and the binary bytes stay untouched.
        import importlib
        import os
        subject = importlib.import_module('dispatcher_4000_exit_static')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            binary = root / 'hl-node'
            binary.write_bytes(b'pinned-binary')
            for kind in ('hardlink', 'symlink'):
                output = root / ('out-' + kind)
                output.mkdir()
                if kind == 'hardlink':
                    os.link(binary, output / 'records.json')
                else:
                    os.symlink(binary, output / 'records.json')
                with self.assertRaisesRegex(
                        ValueError, 'overwrite the pinned binary'):
                    subject.generate(binary, output)
                self.assertEqual(binary.read_bytes(),
                                 b'pinned-binary')
            plain = root / 'plain'
            subject._refuse_output_alias(
                binary, plain, ('records.json',))
            self.assertFalse(plain.exists())

