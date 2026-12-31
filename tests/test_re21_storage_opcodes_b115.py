import importlib.util
import itertools
import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("re21_storage_opcodes_b115", ROOT / "tools" / "re21_storage_opcodes_b115.py")
tool = importlib.util.module_from_spec(spec)
sys.modules["re21_storage_opcodes_b115"] = tool
spec.loader.exec_module(tool)

FOLDER = ROOT / "research" / "work-items" / "RE-021-storage-opcodes-table-b-115"


def sample(every, kinds=None, limit=None):
    out = []
    for i, c in enumerate(tool.all_cases()):
        if i % every == 0 and (kinds is None or c["kind"] in kinds):
            out.append(c)
        if limit and i >= limit:
            break
    return out


class StorageOpcodes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = tool.Image(tool.BINARY.read_bytes())

    def test_sample_matches_machine_code(self):
        cases = sample(5)
        n, bad, machine = tool.evaluate(self.image, cases=iter(cases))
        self.assertEqual((n, bad), (len(cases), 0))
        kinds = {c["kind"] for c in cases}
        self.assertEqual(kinds, {"sload", "sstore", "store", "tload", "tstore"})

    def test_real_handlers_are_executed_in_full(self):
        cases = sample(1)
        n, bad, machine = tool.evaluate(self.image, cases=iter(cases))
        self.assertEqual(bad, 0)
        _, decoded = tool.static_evidence(self.image)
        for start in (tool.SLOAD_B, tool.SLOAD_C, tool.SSTORE_B, tool.TLOAD_B, tool.TSTORE_B, tool.TLOAD_C, tool.TSTORE_C,
                      tool.STORE_B, tool.STORE_C, tool.COST_B):
            insns = [va for va, f in decoded[start] if f]
            self.assertTrue(all(va in machine.seen for va in insns), hex(start))

    def test_model_mutants_are_detected(self):
        for name in tool.MODEL_MUTANTS:
            n, bad, _ = tool.evaluate(self.image, mut=frozenset([name]), stop_on_first=True, cases=tool.all_cases())
            self.assertGreater(bad, 0, name)

    def test_code_mutants_are_detected(self):
        for va, byte, what in tool.BYTE_MUTANTS:
            self.assertNotEqual(self.image.code(va, 1)[0], byte, what)
            n, bad, _ = tool.evaluate(self.image, override={va: byte}, stop_on_first=True, cases=tool.all_cases())
            self.assertGreater(bad, 0, what)

    def test_unchanged_byte_is_refused_by_controls(self):
        va = tool.BYTE_MUTANTS[0][0]
        original = self.image.code(va, 1)[0]
        saved = tool.BYTE_MUTANTS[0]
        tool.BYTE_MUTANTS[0] = (va, original, "unchanged")
        try:
            with self.assertRaises(tool.ToolError):
                tool.controls(self.image, tool.all_cases)
        finally:
            tool.BYTE_MUTANTS[0] = saved

    def test_input_digest_and_range_are_enforced(self):
        corrupt = bytearray(self.image.data)
        corrupt[self.image.text["offset"] + 3] ^= 0x10
        with self.assertRaises(tool.ToolError):
            tool.Image(bytes(corrupt))
        with self.assertRaises(tool.ToolError):
            self.image.code(self.image.text["address"] + self.image.text["size"], 4)

    def test_opcode_table_slots_and_pinned_bytes(self):
        consts, _ = tool.static_evidence(self.image)
        slots = consts["opcode_table_slots"]
        self.assertEqual(slots["B-first:SLOAD:0x54"]["handler"], "0x4330ea0")
        self.assertEqual(slots["B-second:SSTORE:0x55"]["handler"], "0x4331150")
        self.assertEqual(slots["C:SLOAD:0x54"]["handler"], "0x4f04140")
        self.assertEqual(slots["C:TSTORE:0x5d"]["handler"], "0x4f04dd0")
        self.assertEqual(len(consts["checked_bytes"]), len(tool.CHECKED))
        self.assertEqual(consts["functions"]["0x4331150"]["direct_calls"], ["0x4326080", "0x433c830", "0x433cac0"])
        if FOLDER.exists():
            self.assertEqual(json.loads((FOLDER / "constants.json").read_text()), json.loads(json.dumps(consts, sort_keys=True)))

    def test_wrong_pinned_bytes_are_refused(self):
        saved = tool.CHECKED
        tool.CHECKED = ((saved[0][0], "00 00", "wrong"),) + saved[1:]
        try:
            with self.assertRaises(tool.ToolError):
                tool.static_evidence(self.image)
        finally:
            tool.CHECKED = saved

    def test_price_and_refund_reconstruction(self):
        p = {off: 1 for off in tool.PARAM_OFFS}
        p.update({0xa0: 20000, 0xa8: 5000, 0xd0: 2100, 0xb0: 4800, 0x138: 19900, 0x140: 2800})
        self.assertEqual(tool.sstore_cost(p, 1, 0, 0, 7, 1), 22100)
        self.assertEqual(tool.sstore_cost(p, 1, 7, 7, 9, 0), 5000)
        self.assertEqual(tool.sstore_cost(p, 1, 7, 9, 8, 1), 2100)
        self.assertEqual(tool.sstore_refund(p, 1, 7, 7, 0), 4800)
        self.assertEqual(tool.sstore_refund(p, 1, 0, 5, 0), 19900 + 0)
        with self.assertRaises(tool.Panic):
            tool.sstore_cost({**p, 0xd0: tool.M64}, 1, 0, 0, 7, 1)

    def test_journal_entry_layout(self):
        c = next(c for c in tool.all_cases() if c["kind"] == "store" and c["found"] and c["tag"] < 2
                 and c["rec"][1] != c["value"] and not c["aflags"] & 4)
        want = tool.model(c)
        jb = want["R"]["jbuf"]
        host = want["R"]["host"]
        self.assertEqual(tool.u(host, tool.H_JOURNAL + 16, 8), c["jlen"] + 2)
        touch = jb[c["jlen"] * tool.ENTRY:(c["jlen"] + 1) * tool.ENTRY]
        write = jb[(c["jlen"] + 1) * tool.ENTRY:(c["jlen"] + 2) * tool.ENTRY]
        self.assertEqual((touch[0], bytes(touch[1:21])), (2, c["addr"]))
        key, old = tool.w32(c["key"]), tool.w32(c["rec"][1])
        self.assertEqual((write[0], bytes(write[1:21]), bytes(write[0x18:0x38]), bytes(write[0x38:0x58])), (8, c["addr"], key, old))
        self.assertEqual(bytes(write[0x15:0x18]), key[:3])
        self.assertEqual(want["R"]["rec"][32:64], tool.w32(c["value"]))

    def test_error_results_of_sload(self):
        base = next(c for c in tool.all_cases() if c["kind"] == "sload" and c["n"] == 1 and c["found"] and c["tag"] == 2)
        for spec, code in ((7, tool.R_OOG), (6, tool.R_FATAL)):
            c = dict(base, spec=spec)
            self.assertEqual(tool.model(c)["ret"], ("ret", code))
        self.assertEqual(tool.model(dict(base, n=0, stack=[]))["ret"], ("ret", tool.R_UNDERFLOW))

    def test_case_stream_is_deterministic_and_large(self):
        first = [c["key"] for c in itertools.islice(tool.all_cases(), 50)]
        second = [c["key"] for c in itertools.islice(tool.all_cases(), 50)]
        self.assertEqual(first, second)
        self.assertEqual(sum(1 for _ in tool.all_cases()), tool.TOTAL)
        self.assertGreaterEqual(tool.TOTAL, 10000)

    def test_generated_summary_if_present(self):
        path = FOLDER / "measure.json"
        if not path.exists():
            return  # the evidence folder is only present in a checkout that carries the packet
        m = json.loads(path.read_text())
        self.assertEqual((m["cases"], m["mismatches"]), (tool.TOTAL, 0))
        self.assertEqual(m["negative_controls"], m["negative_detected"])
        self.assertGreaterEqual(m["negative_controls"], 30)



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
        class Buf(bytearray):
            pass
        class Mut(frozenset):
            pass
        _buf = bytearray(4)
        tool.put(_buf, 0, 2, 0x1234)
        self.assertEqual(tool.u(bytes(_buf), 0, 2), 0x1234)
        self.assertEqual(tool.s64((1 << 64) - 1), -1)
        self.assertEqual(tool.sat_add_i64(5, 7), 12)
        self.assertEqual(tool.sat_sub_i64(5, 7), (1 << 64) - 2)
        self.assertEqual(tool.w32(1), b'\x01' + bytes(31))
        _p = {0xa0: 20000, 0xa8: 5000, 0xb0: 4800, 0xd0: 2100, 0x138: 100, 0x140: 200}
        self.assertEqual(tool.sstore_cost(_p, 1, 0, 0, 1, 0), 20000)
        self.assertEqual(tool.sstore_refund(_p, 1, 1, 1, 0), 4800)
        self.assertEqual(tool.wtag(0), '0')
        self.assertEqual(tool.wtag(255), '0xff')
        for fn, args in ((tool.put, (Buf(bytearray(4)), 0, 2, 1)),
                         (tool.put, (bytearray(4), True, 2, 1)),
                         (tool.u, (Blob(b'\x34\x12'), 0, 2)),
                         (tool.u, (b'\x34\x12', Va(0), 2)),
                         (tool.s64, (Va(5),)),
                         (tool.s64, (True,)),
                         (tool.sat_add_i64, (Va(5), 7)),
                         (tool.sat_sub_i64, (5, Va(7))),
                         (tool.w32, (Va(1),)),
                         (tool.w32, (True,)),
                         (lambda: tool.sstore_cost(Map(_p), 1, 0, 0, 1, 0), ()),
                         (lambda: tool.sstore_cost(_p, Va(1), 0, 0, 1, 0), ()),
                         (lambda: tool.sstore_cost(_p, 1, 0, 0, Va(1), 0), ()),
                         (lambda: tool.sstore_refund(_p, 1, 1, 1, Va(0)), ()),
                         (lambda: tool.sstore_refund(_p, 1, 1, 1, 0, Mut()), ()),
                         (tool.wtag, (Va(255),)),
                         (tool.wtag, (True,))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)


import unittest as _ut
import importlib.util as _ilu
from pathlib import Path as _Path
_spec = _ilu.spec_from_file_location("re21_storage_opcodes_b115", _Path(__file__).resolve().parents[1] / "tools" / "re21_storage_opcodes_b115.py")
TOOL_MOD = _ilu.module_from_spec(_spec)
_spec.loader.exec_module(TOOL_MOD)


class FailExactTests(_ut.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                TOOL_MOD.fail(message)
        with self.assertRaisesRegex(Exception, "checked fact"):
            TOOL_MOD.fail("checked fact")


def _with_section_table(img):
    """import_name follows the sh_link of .dynsym, so the image needs a section header table."""
    import struct
    names = [s["name"] for s in img.secs]
    symbols, strings = names.index(".dynsym"), names.index(".dynstr")
    img.secs[symbols].setdefault("size", 24)
    img.secs[strings].setdefault("size", 8)
    for i, section in enumerate(img.secs):
        section.setdefault("type", 3 if i == strings else 1)
    data = bytearray(img.data)
    table = len(data)
    data += bytes(64 * len(names))
    struct.pack_into("<Q", data, 40, table)
    struct.pack_into("<H", data, 58, 64)
    struct.pack_into("<I", data, table + 64 * symbols + 40, strings)
    img.data = bytes(data)
    return img


class DeletedImageFieldTests(_ut.TestCase):
    def make_image(self):
        img = object.__new__(TOOL_MOD.Image)
        data = bytearray(128)
        data[64:68] = b"foo\0"
        img.data = bytes(data)
        img.secs = [dict(name=".dynsym", offset=0), dict(name=".dynstr", offset=64)]
        img.mapped = [(0x1000, 0, 64, ".text")]
        img.relative = {0x2000: 7}
        img.imports = {0x3000: 0}
        img.text = dict(address=0x1000, offset=0, size=64)
        return _with_section_table(img)

    def test_deleted_image_fields_refused(self):
        img = self.make_image()
        self.assertEqual(img.import_name(0x3000), "foo")
        self.assertEqual(img.section_of(0x1000), (".text", 0))
        self.assertEqual(img.read(0x1000, 4), bytes(4))
        self.assertEqual(img.word(0x2000), 7)
        self.assertEqual(img.word(0x1000), 0)
        self.assertEqual(img.code(0x1000, 4), bytes(4))
        for field, call in (('data', lambda i: i.read(0x1000, 4)),
                            ('secs', lambda i: i.import_name(0x3000)),
                            ('mapped', lambda i: i.section_of(0x1000)),
                            ('relative', lambda i: i.word(0x2000)),
                            ('imports', lambda i: i.import_name(0x3000)),
                            ('text', lambda i: i.code(0x1000, 4))):
            img = self.make_image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


if __name__ == "__main__":
    unittest.main()
