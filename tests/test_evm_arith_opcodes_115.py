import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evm_arith_opcodes_115 as tool  # noqa: E402

M = tool.M256
IMAGE = tool.base.Image(tool.BINARY.read_bytes())
HANDLERS = tool.handler_table(IMAGE)


def case(op, stack, spec=20, gas=1_000_000, per_byte=50, fam="B"):
    return {"fam": fam, "op": op, "spec": spec, "n": len(stack), "stack": list(stack), "gas": gas,
            "per_byte": per_byte, "i": 0}


def run(c):
    m = tool.XMachine(IMAGE)
    got = tool.run_case(m, IMAGE, c, HANDLERS[(c["fam"], c["op"])])
    return got


def result_word(got, c):
    stk = got["after"]["stk"]
    return int.from_bytes(stk[32 * (got["n"] - 1):32 * got["n"]], "little")


class TableTests(unittest.TestCase):
    def test_binary_digest_is_pinned(self):
        self.assertEqual(tool.SHA256, "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        corrupt = bytearray(IMAGE.data)
        corrupt[IMAGE.text["offset"] + 7] ^= 1
        with self.assertRaises(tool.ToolError):
            tool.base.Image(bytes(corrupt))

    def test_two_b_tables_agree_and_slot_is_opcode(self):
        for op in tool.NAMES:
            a, b = (IMAGE.relative[t + 8 * op] for t in tool.TABLES["B"])
            self.assertEqual(a, b)
        self.assertEqual(IMAGE.relative[0x6485ef8 + 8 * 0x01], 0x432d0e0)
        self.assertEqual(IMAGE.relative[0x649eea0 + 8 * 0x01], 0x546a5a0)

    def test_mismatching_tables_are_rejected(self):
        saved = tool.TABLES["B"]
        tool.TABLES["B"] = (0x6485ef8, 0x649eea0)
        try:
            with self.assertRaises(tool.ToolError):
                tool.handler_of(IMAGE, "B", 0x01)
        finally:
            tool.TABLES["B"] = saved

    def test_out_of_text_address_rejected(self):
        with self.assertRaises(tool.ToolError):
            IMAGE.code(IMAGE.text["address"] + IMAGE.text["size"] + 0x100, 4)


class ModelTests(unittest.TestCase):
    def apply(self, op, top, second=0, third=0, spec=20):
        return tool.apply_op(op, [top, second, third], spec)

    def test_arithmetic_edges(self):
        self.assertEqual(self.apply(1, M, 1), 0)
        self.assertEqual(self.apply(3, 0, 1), M)
        self.assertEqual(self.apply(4, 7, 0), 0)
        self.assertEqual(self.apply(5, 1 << 255, M), 1 << 255)
        self.assertEqual(self.apply(5, M - 6, 2), M - 2)  # -7 / 2 = -3 (truncation)
        self.assertEqual(self.apply(7, M - 6, 3), M)  # -7 % 3 = -1
        self.assertEqual(self.apply(8, M, 2, 3), 2)
        self.assertEqual(self.apply(9, M, M, 7), pow(M, 2, 7))
        self.assertEqual(self.apply(0x0a, 2, 256), 0)
        self.assertEqual(self.apply(0x0b, 0, 0x80), M - 0x7f)
        self.assertEqual(self.apply(0x0b, 31, 0x80), 0x80)

    def test_bitwise_edges(self):
        self.assertEqual(self.apply(0x1a, 31, 0xab), 0xab)
        self.assertEqual(self.apply(0x1a, 32, 0xab), 0)
        self.assertEqual(self.apply(0x1b, 255, 1), 1 << 255)
        self.assertEqual(self.apply(0x1b, 256, 1), 0)
        self.assertEqual(self.apply(0x1d, 300, 1 << 255), M)
        self.assertEqual(self.apply(0x1d, 1, M), M)
        self.assertEqual(self.apply(0x1e, 0), 256)
        self.assertEqual(self.apply(0x1e, M), 0)

    def test_gates_and_underflow(self):
        self.assertEqual(tool.model(case(0x1b, [1, 1], spec=4))[0], tool.R_NOT_ACTIVATED)
        self.assertEqual(tool.model(case(0x1b, [1, 1], spec=5))[0], tool.R_OK)
        self.assertEqual(tool.model(case(0x1e, [1], spec=12))[0], tool.R_NOT_ACTIVATED)
        self.assertEqual(tool.model(case(0x1e, [1], spec=13))[0], tool.R_OK)
        self.assertEqual(tool.model(case(0x01, [1]))[0], tool.R_UNDERFLOW)
        self.assertEqual(tool.model(case(0x08, [1, 2]))[0], tool.R_UNDERFLOW)
        self.assertEqual(tool.model(case(0x15, []))[0], tool.R_UNDERFLOW)

    def test_exp_gas(self):
        self.assertEqual(tool.exp_cost(0, 50), 0)
        self.assertEqual(tool.exp_cost(0xff, 50), 50)
        self.assertEqual(tool.exp_cost(0x100, 50), 100)
        self.assertEqual(tool.model(case(0x0a, [0x100, 2], gas=99))[0], tool.R_OOG)
        self.assertEqual(tool.model(case(0x0a, [0x100, 2], gas=100))[3], 0)


class MachineCodeTests(unittest.TestCase):
    def test_every_family_runs_add(self):
        for fam in ("B", "C"):
            c = case(0x01, [M, 2], fam=fam)
            got = run(c)
            self.assertEqual(got["ret"], ("ret", 0))
            self.assertEqual(result_word(got, c), 1)
            self.assertTrue(tool.compare(c, tool.model(c), got))

    def test_division_by_zero_and_sdiv_overflow(self):
        for op, stack, want in ((4, [0, 5], 0), (5, [M, 1 << 255], 1 << 255), (6, [0, 9], 0), (7, [3, M - 6], M)):
            c = case(op, stack)
            got = run(c)
            self.assertEqual(result_word(got, c), want, hex(op))
            self.assertTrue(tool.compare(c, tool.model(c), got))

    def test_exp_out_of_gas_pops_but_keeps_words(self):
        c = case(0x0a, [0x100, 3], gas=99)
        got = run(c)
        self.assertEqual(got["ret"], ("ret", tool.R_OOG))
        self.assertEqual(got["n"], 1)
        self.assertEqual(got["gas"], 99)
        self.assertTrue(tool.compare(c, tool.model(c), got))

    def test_shift_gate_and_clz(self):
        c = case(0x1b, [1, 1], spec=4)
        self.assertEqual(run(c)["ret"], ("ret", tool.R_NOT_ACTIVATED))
        c = case(0x1e, [1], spec=13)
        got = run(c)
        self.assertEqual(result_word(got, c), 255)

    def test_wrong_model_is_detected(self):
        c = case(0x03, [1, 2])
        got = run(c)
        self.assertTrue(tool.compare(c, tool.model(c), got))
        self.assertFalse(tool.compare(c, tool.model(c, frozenset(["swap_operands"])), got))

    def test_corrupted_code_is_detected(self):
        h = HANDLERS[("B", 0x01)]
        cases = [case(0x01, [1, 2]), case(0x01, [1])]
        self.assertFalse(tool.detects(IMAGE, h, cases))
        # change the underflow result code 0x2c (mov $0x2c,%al) of ADD
        at = next(a for a in range(h, h + 0x50) if IMAGE.code(a, 2) == b"\xb0\x2c") + 1
        self.assertTrue(tool.detects(IMAGE, h, cases, override={at: 0x2d}))

    def test_unknown_instruction_is_an_error_not_a_pass(self):
        h = HANDLERS[("B", 0x01)]
        c = case(0x01, [1, 2])
        m = tool.XMachine(IMAGE, {h: 0x0f, h + 1: 0xff})  # ud0-like bytes: unsupported
        with self.assertRaises(tool.ToolError):
            tool.run_case(m, IMAGE, c, h)


class OutputTests(unittest.TestCase):
    def test_byte_mutants_are_derived_from_decoded_handlers(self):
        decoded, info = tool.static_rows(IMAGE, HANDLERS)
        rows = tool.byte_mutants(IMAGE, HANDLERS, decoded)
        self.assertGreater(len(rows), 100)
        for fam, op, at, byte, what in rows:
            self.assertNotEqual(IMAGE.code(at, 1)[0], byte)
        self.assertEqual(info[HANDLERS[("B", 0x1b)]]["gate"], 5)
        self.assertEqual(info[HANDLERS[("C", 0x1e)]]["gate"], 13)

    def test_cases_are_deterministic(self):
        a = tool.cases_for("B", 0x0a)
        b = tool.cases_for("B", 0x0a)
        self.assertEqual(a, b)
        self.assertEqual(len(a), tool.COUNTS[0x0a])



class ExactTypeControls(unittest.TestCase):
    def test_exact_operands(self):
        class Va(int):
            pass
        class Keys(list):
            pass
        class Text(str):
            pass
        class Got(tuple):
            pass
        class Map(dict):
            pass
        class Blob(bytes):
            pass
        class Real(float):
            pass
        class Frozen(frozenset):
            pass
        self.assertEqual(tool.sgn(5), 5)
        self.assertEqual(tool.sgn(1 << 255), -(1 << 255))
        self.assertEqual(tool.exp_cost(0, 50), 0)
        self.assertEqual(tool.exp_cost(256, 50), 100)
        self.assertEqual(tool.apply_op(0x01, [2, 3], 20), 5)
        self.assertEqual(tool.wtag(None), '-')
        self.assertEqual(tool.wtag(5), '0x5')
        self.assertEqual(tool.outcome({'op': 0x01}, (0,)), 'add/ok')
        for fn, args, kw in ((tool.sgn, (True,), {}),
                         (tool.sgn, (Va(5),), {}),
                         (tool.exp_cost, (True, 50), {}),
                         (tool.exp_cost, (256, Va(50)), {}),
                         (tool.apply_op, (True, [2, 3], 20), {}),
                         (tool.apply_op, (0x01, Keys([2, 3]), 20), {}),
                         (tool.apply_op, (0x01, [2, 3], Va(20)), {}),
                         (tool.apply_op, (0x01, [2, 3], 20), {'mut': Frozen()}),
                         (tool.apply_op, (0x01, [2, 3], 20), {'mut': set()}),
                         (tool.wtag, (Va(5),), {}),
                         (tool.wtag, (True,), {}),
                         (tool.outcome, (Map({'op': 1}), (0,)), {}),
                         (tool.outcome, ({'op': 1}, Got((0,))), {})):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args, **kw)

class WordDomainTests(unittest.TestCase):
    def test_out_of_domain_words_refused(self):
        class Va(int):
            pass
        for fn, args in ((tool.apply_op, (0x19, [-1], 20)),
                         (tool.apply_op, (0x19, [1 << 256], 20)),
                         (tool.apply_op, (0x04, [1 << 256, 1], 20)),
                         (tool.apply_op, (0x01, [-1, 0], 20)),
                         (tool.apply_op, (0x01, [True, 1], 20)),
                         (tool.apply_op, (0x01, [Va(2), 3], 20)),
                         (tool.apply_op, (0x01, [], 20)),
                         (tool.apply_op, (0x01, [1, 2, 3, 4], 20)),
                         (tool.apply_op, (0x01, [2, 3], -1)),
                         (tool.apply_op, (0x01, [2, 3], 256)),
                         (tool.sgn, (-1,)),
                         (tool.sgn, (1 << 256,)),
                         (tool.exp_cost, (-256, 50)),
                         (tool.exp_cost, (1 << 256, 50)),
                         (tool.exp_cost, (256, -50))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

    def test_model_state_domain_refused(self):
        bad = ({"op": 1, "spec": 20, "n": 5, "stack": [10, 3, 0, 7], "gas": 100, "per_byte": 50},
               {"op": 1, "spec": 20, "n": 2, "stack": [3, 2], "gas": -5, "per_byte": 50},
               {"op": 0x15, "spec": 20, "n": 2, "stack": [-1, 0], "gas": 100, "per_byte": 50},
               {"op": 1, "spec": 20, "n": 2, "stack": [3, 1 << 256], "gas": 100, "per_byte": 50},
               {"op": 1, "spec": 300, "n": 2, "stack": [3, 2], "gas": 100, "per_byte": 50},
               {"op": 0x0a, "spec": 20, "n": 2, "stack": [256, 2], "gas": 100000, "per_byte": -1})
        for c in bad:
            with self.assertRaisesRegex(ValueError, 'exact'):
                tool.model(c)

    def test_domain_boundaries_still_model(self):
        self.assertEqual(tool.apply_op(0x19, [0], 20), M)
        self.assertEqual(tool.apply_op(0x19, [M], 20), 0)
        self.assertEqual(tool.sgn(M), -1)
        self.assertEqual(tool.exp_cost(M, tool.M64), 32 * tool.M64)
        self.assertEqual(tool.model(case(0x01, [2, 3], spec=255, gas=0, per_byte=0))[0], tool.R_OK)


class Surrogate1145Test(unittest.TestCase):
    def test_refuses_malformed_input_1145(self):
        # Malformed input passed unchecked, so the outcome carried
        # text that cannot be written as UTF-8 (or died raw)
        # instead of refusing the input itself.
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate(tool.pathlib.Path('\ud800'))
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate('')
        with self.assertRaisesRegex(tool.ToolError, "generate"):
            tool.generate('\ud800')
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main(['\ud800'])
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main(['--out', '\ud800'])
        with self.assertRaisesRegex(tool.ToolError, "main"):
            tool.main('--out')
        with self.assertRaises(SystemExit) as _help:
            tool.main(['--help'])
        self.assertEqual(_help.exception.code, 0)

def _pinned_constants_refused_0945():
    # GATE rebound let a fork-gated opcode run early, ARITY rebound
    # changed operand counts and underflow, result codes rebound spelled
    # outcomes no handler returns, M64/M256 rebound changed the
    # gas/stack widths; any name deleted crashed raw. The names could be
    # rebound or deleted unchecked.
    import evm_arith_opcodes_115 as mod
    names = ('ARITY', 'GATE', 'R_OK', 'R_OOG', 'R_NOT_ACTIVATED',
             'R_UNDERFLOW', 'M64', 'M256')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.model({'op': 0x01, 'spec': 20, 'n': 2, 'stack': [3, 4], 'gas': 1000, 'per_byte': 50})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.GATE = {}
        try:
            refused()
        finally:
            mod.GATE = saved['GATE']
        del mod.ARITY
        try:
            refused()
        finally:
            mod.ARITY = saved['ARITY']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    _case = {'op': 0x01, 'spec': 20, 'n': 2, 'stack': [3, 4],
             'gas': 1000, 'per_byte': 50}
    assert mod.model(_case) == (0, 1, {0: 7}, 1000)
    assert mod.model({'op': 0x1b, 'spec': 4, 'n': 2,
                      'stack': [2, 1], 'gas': 1000,
                      'per_byte': 50}) == (0x2b, 2, {}, 1000)
    assert mod.model({'op': 0x15, 'spec': 20, 'n': 1,
                      'stack': [0], 'gas': 1000,
                      'per_byte': 50}) == (0, 1, {0: 1}, 1000)
    assert mod.apply_op(0x19, [0], 20) == (1 << 256) - 1


class PinnedConstantsRefused0945(unittest.TestCase):
    def test_pinned_constants_refused_0945(self):
        _pinned_constants_refused_0945()

if __name__ == "__main__":
    unittest.main()
