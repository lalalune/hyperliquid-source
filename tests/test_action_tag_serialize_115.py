import hashlib
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, 'tools'))
import action_tag_serialize_115 as tool  # noqa: E402

PACKET = os.path.join(ROOT, 'research', 'work-items', 'RE-010-action-serialize-tag-dispatch-115')


class ActionTagSerializeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, tool.BINARY), 'rb') as f:
            data = f.read()
        cls.img = tool.Image(data)
        cls.copies = [tool.decode_copy(cls.img, start) for start in tool.COPIES]
        cls.files, cls.ok = tool.build(ROOT)

    def test_build_passes_all_checks(self):
        self.assertTrue(self.ok)
        self.assertIn('baseline\tmatches', self.files['mutants.tsv'])
        self.assertNotIn('survived', self.files['mutants.tsv'])
        self.assertNotIn('\tNO\n', self.files['cases.tsv'])

    def test_every_copy_has_92_arms_and_full_byte_cover(self):
        for c in self.copies:
            self.assertEqual(len(c['entries']), len(tool.VARIANTS))
            self.assertEqual(len(set(c['entries'])), len(tool.VARIANTS))
            self.assertEqual(c['covered'], c['end'] - c['start'])
            self.assertEqual(c['base'], 0x86)
            self.assertEqual(c['default'], tool.VARIANTS.index('VoteGlobal'))
        self.assertEqual(sorted({c['form'] for c in self.copies}), ['A', 'B'])

    def test_selected_tags(self):
        spec = tool.default_spec()
        first = self.copies[0]
        self.assertEqual(tool.spec_serialize(spec, 0)[2:5], ('VoteGlobal', 'type', 'VoteGlobalAction'))
        self.assertEqual(tool.spec_serialize(spec, 0x85)[0], 20)
        self.assertEqual(tool.spec_serialize(spec, 0x86)[6], 'NoopAction')
        self.assertEqual(tool.spec_serialize(spec, 0x86 + 38)[4], 'topUpIsolatedOnlyMargin')
        self.assertEqual(tool.spec_serialize(spec, 0x86 + 68)[4], 'perpDeploy')
        self.assertEqual(tool.spec_serialize(spec, 0x86 + 92), ('outside-table',))
        self.assertEqual(tool.byte_serialize(self.img, first, 0x86 + 74)[4], 'borrowLend')
        self.assertEqual(tool.byte_serialize(self.img, first, 0x86 + 28)[5], 'load-u32@self+8')
        self.assertEqual(tool.byte_serialize(self.img, self.copies[4], 0x86 + 28)[5], 'self+8')

    def test_instruction_listing_covers_listed_extents(self):
        rows = [line.split('\t') for line in self.files['insns.tsv'].splitlines()[1:]]
        sizes = {}
        for row in rows:
            sizes[int(row[0], 16)] = sizes.get(int(row[0], 16), 0) + int(row[2])
            self.assertEqual(len(bytes.fromhex(row[3])), int(row[2]))
        self.assertEqual(sorted(sizes), [0x2bce570, 0x36aef70, 0x36b3f80, 0x4d84400])
        for c in self.copies:
            if c['start'] in sizes:
                self.assertEqual(sizes[c['start']], c['end'] - c['start'])

    def test_first_entry_after_table_is_not_an_arm(self):
        for c in self.copies:
            self.assertNotIn(c['stop_target'], set(c['entries']))

    def test_generated_files_match_packet(self):
        for name, text in self.files.items():
            with open(os.path.join(PACKET, name), encoding='ascii') as f:
                self.assertEqual(f.read(), text, name)

    def test_manifest_matches_packet(self):
        with open(os.path.join(PACKET, 'MANIFEST.sha256'), encoding='ascii') as f:
            rows = [line.split('  ', 1) for line in f.read().splitlines()]
        names = sorted(n for n in os.listdir(PACKET) if n != 'MANIFEST.sha256')
        self.assertEqual(sorted(n for _, n in rows), names)
        for digest, name in rows:
            with open(os.path.join(PACKET, name), 'rb') as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), digest, name)

    # negative controls
    def test_spec_mutants_are_detected(self):
        spec = tool.default_spec()
        del spec['renames']['Bole']
        self.assertIsNotNone(tool.compare(self.img, self.copies, spec))
        spec = tool.default_spec()
        spec['niche_base'] = 0x87
        self.assertIsNotNone(tool.compare(self.img, self.copies, spec))
        spec = tool.default_spec()
        spec['inlined'].clear()
        self.assertIsNotNone(tool.compare(self.img, self.copies, spec))
        self.assertIsNone(tool.compare(self.img, self.copies, tool.default_spec()))

    def test_byte_mutants_are_detected(self):
        results = [tool.judge(self.img, self.copies, tool.default_spec(), m, tool.COPIES[0])
                   for _, m in tool.byte_mutants(self.img, tool.COPIES[0])]
        self.assertEqual(len(results), 6)
        self.assertTrue(all(r == 'killed' for r, _ in results))

    def test_unknown_bytes_fail_closed(self):
        with self.assertRaises(tool.DecodeError):
            tool.step(b'\x0f\x0b\x00\x00', 0x1000)
        with self.assertRaises(tool.DecodeError):
            tool.step(b'\x48\x8b\x45\x08', 0x1000)

    def test_out_of_extent_and_wrong_start(self):
        with self.assertRaises(tool.DecodeError):
            tool.decode_copy(self.img, tool.COPIES[0] + 1)
        with self.assertRaises(tool.DecodeError):
            tool.prologue(self.img, tool.COPIES[0] + 0x40)
        with self.assertRaises(tool.DecodeError):
            self.img.read(0x10, 4)

    def test_wrong_binary_digest_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, tool.BINARY)
            os.makedirs(os.path.dirname(path))
            with open(path, 'wb') as f:
                f.write(b'\x7fELF\x02\x01' + b'\0' * 58)
            with self.assertRaises(SystemExit):
                tool.build(tmp)



# ---- exact-record tests (appended) ----
import struct as _struct
import unittest as _unittest

_T = tool
_TEXT_ADDR, _TEXT_SIZE = 0x100000, 0x10000


def _secs():
    return [{"name": ".text", "type": 1, "address": _TEXT_ADDR, "size": _TEXT_SIZE, "offset": 0}]


def _lea(modrm, va, target):
    return b"\x48\x8d" + bytes([modrm]) + _struct.pack("<i", target - (va + 7))


def _arm(start, names, kind, call_target, unit=None):
    out = bytearray()
    va = start

    def emit(b):
        nonlocal va
        out.extend(b)
        va += len(b)

    emit(b"\x48\x8d\x3c\x24" if kind == "unit" else b"\x48\x8d\x0c\x24")
    for k, (name_va, size) in enumerate(names):
        emit(_lea(0x05, va, name_va))
        emit(b"\x48\x89\x04\x24" if k == 0 else b"\x48\x89\x44\x24" + bytes([16 * k]))
        emit(b"\x48\xc7\x44\x24" + bytes([16 * k + 8]) + _struct.pack("<i", size))
    emit(b"\x48\x89\x74\x24\x40")
    if kind == "self8":
        emit(b"\x48\x83\xc7\x08")
    else:
        emit(_lea(0x15, va, unit[0]))
        emit(b"\xb9" + _struct.pack("<i", unit[1]))
    emit(b"\xe8" + _struct.pack("<i", call_target - (va + 5)))
    emit(b"\xc3")
    return bytes(out)


def _image():
    data = bytearray(_TEXT_SIZE)
    strings = {}
    pos = 0x400
    for s in ("Action", "Noop", "type", "noop", "Order", "order", "NoopAction"):
        strings[s] = _TEXT_ADDR + pos
        raw = s.encode()
        data[pos:pos + len(raw)] = raw
        pos += len(raw) + 1
    start = _TEXT_ADDR
    table = start + 0x300
    pro = b"\x48\x83\xec\x48\x48\x8b\x07\x48\x2d" + _struct.pack("<i", 0x86)
    pro += b"\xb9" + _struct.pack("<i", 20)
    pro += b"\x48\x0f\x43\xc8\x48\x8d\x05" + _struct.pack("<i", table - (start + 29))
    pro += b"\x48\x63\x0c\x88\x48\x01\xc1\xff\xe1"
    data[0:len(pro)] = pro
    arm0 = start + len(pro)
    a0 = _arm(arm0, [(strings["Action"], 6), (strings["Noop"], 4),
                     (strings["type"], 4), (strings["noop"], 4)], "unit", 0x2000,
              unit=(strings["NoopAction"], 10))
    data[arm0 - start:arm0 - start + len(a0)] = a0
    arm1 = arm0 + len(a0)
    a1 = _arm(arm1, [(strings["Action"], 6), (strings["Order"], 5),
                     (strings["type"], 4), (strings["order"], 5)], "self8", 0x2008)
    data[arm1 - start:arm1 - start + len(a1)] = a1
    end = arm1 + len(a1)
    _struct.pack_into("<i", data, table - start, arm0 - table)
    _struct.pack_into("<i", data, table - start + 4, arm1 - table)
    _struct.pack_into("<i", data, table - start + 8, start - table)
    return _T.Image(bytes(data), _secs(), {start: {"start": start, "end": end}}), start, end


class ExactRecordTests(_unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img, cls.start, cls.end = _image()
        cls.copy = _T.decode_copy(cls.img, cls.start)
        cls.spec = _T.default_spec()

    def test_spec_serialize_spellings_refuse(self):
        self.assertEqual(_T.spec_serialize(self.spec, 0)[2], "VoteGlobal")
        self.assertEqual(_T.spec_serialize(self.spec, 0x86)[6], "NoopAction")
        self.assertEqual(_T.spec_serialize(self.spec, 0x86 + 92), ("outside-table",))
        for bad_tag in (True, 1.0, float(0x86 + 5), -1, 1 << 64, "0x86"):
            with self.assertRaises(_T.EvidenceError):
                _T.spec_serialize(self.spec, bad_tag)
        for bad_copy in (float(_T.COPIES[0]), True, "x"):
            with self.assertRaises(_T.EvidenceError):
                _T.spec_serialize(self.spec, 0x86 + 28, bad_copy)
        self.assertEqual(_T.spec_serialize(self.spec, 0x86 + 28, _T.COPIES[0])[5], "load-u32@self+8")
        spec = _T.default_spec()
        spec["variants"] = tuple(spec["variants"])
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        spec["variants"] = spec["variants"] + ["Order"]
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        spec["niche_base"] = True
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        spec["dataful"] = "Nope"
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0)
        spec = _T.default_spec()
        spec["extra"] = 1
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        del spec["tag"]
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        spec["unit"] = list(spec["unit"])
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86)
        spec = _T.default_spec()
        spec["inlined"] = {(float(_T.COPIES[0]), "SpotUser"): "load-u32@self+8"}
        with self.assertRaises(_T.EvidenceError):
            _T.spec_serialize(spec, 0x86 + 28, _T.COPIES[0])

    def test_wire_name_spellings_refuse(self):
        self.assertEqual(_T.wire_name(self.spec, "Bole"), "borrowLend")
        self.assertEqual(_T.wire_name(self.spec, "Order"), "order")
        for bad in (123, "", b"Order", "a b"):
            with self.assertRaises(_T.EvidenceError):
                _T.wire_name(self.spec, bad)

    def test_image_spellings_refuse(self):
        self.assertEqual(self.img.read(_TEXT_ADDR, 4), self.img.data[:4])
        with self.assertRaises(_T.DecodeError):
            self.img.read(0x10, 4)
        for va, size in ((True, 1), (float(_TEXT_ADDR), 4), (_TEXT_ADDR, True),
                         (_TEXT_ADDR, -1), (_TEXT_ADDR, 2.0)):
            with self.assertRaises(_T.EvidenceError):
                self.img.read(va, size)
        with self.assertRaises(_T.EvidenceError):
            _T.Image(bytearray(self.img.data), _secs(), {})
        with self.assertRaises(_T.EvidenceError):
            _T.Image(list(self.img.data[:16]), _secs(), {})
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, tuple(_secs()), {})
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, {"a": 1}, {})
        secs = _secs()
        secs[0] = dict(secs[0], type=8.0)
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, secs, {})
        secs = _secs()
        del secs[0]["size"]
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, secs, {})
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, _secs(), {float(_TEXT_ADDR): {"start": _TEXT_ADDR, "end": _TEXT_ADDR + 16}})
        with self.assertRaises(_T.EvidenceError):
            _T.Image(self.img.data, _secs(), {_TEXT_ADDR: {"start": _TEXT_ADDR + 16, "end": _TEXT_ADDR + 32}})
        with self.assertRaises(_T.EvidenceError):
            self.img.patched(_TEXT_ADDR, [1, 2])
        with self.assertRaises(_T.EvidenceError):
            self.img.patched(float(_TEXT_ADDR), b"\x90")
        patched = self.img.patched(_TEXT_ADDR + 40, b"\x90")
        self.assertEqual(patched.read(_TEXT_ADDR + 40, 1), b"\x90")

    def test_byte_evaluation_spellings_refuse(self):
        self.assertEqual(_T.step(b"\xc3", _TEXT_ADDR), (1, ("ret",)))
        with self.assertRaises(_T.DecodeError):
            _T.step(b"\x0f\x0b\x00\x00", _TEXT_ADDR)
        with self.assertRaises(_T.DecodeError):
            _T.step(b"\xe8\x01", _TEXT_ADDR)
        self.assertIsNone(_T.modrm(b"\x48\x8b\x05", _TEXT_ADDR))
        for bad in (bytearray(b"\xc3"), "abc", [0x48, 0x89, 0xc3]):
            with self.assertRaises(_T.EvidenceError):
                _T.step(bad, _TEXT_ADDR)
            with self.assertRaises(_T.EvidenceError):
                _T.modrm(bad, _TEXT_ADDR)
        with self.assertRaises(_T.EvidenceError):
            _T.step(b"\xc3", True)
        with self.assertRaises(_T.EvidenceError):
            _T.prologue(object(), _TEXT_ADDR)
        with self.assertRaises(_T.EvidenceError):
            _T.prologue(self.img, True)
        with self.assertRaises(_T.DecodeError):
            _T.prologue(self.img, _TEXT_ADDR + 0x40)
        with self.assertRaises(_T.EvidenceError):
            _T.sweep(self.img, self.end, self.start)
        with self.assertRaises(_T.EvidenceError):
            _T.run_arm(self.img, "x", self.start, self.start, self.end)
        with self.assertRaises(_T.EvidenceError):
            _T.run_arm(self.img, "B", self.start, self.start, self.end, limit=True)
        with self.assertRaises(_T.EvidenceError):
            _T.run_arm(self.img, "B", self.start, self.start, self.end, limit=0)
        with self.assertRaises(_T.EvidenceError):
            _T.slice_text(self.img, {0: ("addr", _TEXT_ADDR), 8: ("imm", True)}, 0)
        with self.assertRaises(_T.EvidenceError):
            _T.slice_text(self.img, [1], 0)
        with self.assertRaises(_T.EvidenceError):
            _T.normalize(self.img, [0x2000, {}, {}])
        call = _T.run_arm(self.img, "B", self.copy["entries"][1], self.start, self.end)[0]
        names, payload, unit, _ = _T.normalize(self.img, call)
        self.assertEqual((names[1], payload, unit), ("Order", "self+8", "-"))

    def test_copy_and_output_spellings_refuse(self):
        self.assertEqual(_T.byte_serialize(self.img, self.copy, 0x86)[3], "type")
        self.assertEqual(_T.byte_serialize(self.img, self.copy, 0x86 + 1)[4], "order")
        self.assertEqual(_T.byte_serialize(self.img, self.copy, 0x86 + 2), ("outside-table",))
        for bad_tag in (True, -1, 1.0):
            with self.assertRaises(_T.EvidenceError):
                _T.byte_serialize(self.img, self.copy, bad_tag)
        copy = dict(self.copy, entries=tuple(self.copy["entries"]))
        with self.assertRaises(_T.EvidenceError):
            _T.byte_serialize(self.img, copy, 0x86)
        copy = dict(self.copy, base=float(0x86))
        with self.assertRaises(_T.EvidenceError):
            _T.byte_serialize(self.img, copy, 0x86)
        copy = dict(self.copy)
        del copy["arms"]
        with self.assertRaises(_T.EvidenceError):
            _T.byte_serialize(self.img, copy, 0x86)
        for bad_args in ((True, 0x86), (3, -1), (3, float(0x86))):
            with self.assertRaises(_T.EvidenceError):
                _T.tags_for(*bad_args)
        self.assertEqual(_T.tags_for(3, 5), [0, 1, 2, 3, 4, 5, 6, 7, 8])
        with self.assertRaises(_T.EvidenceError):
            _T.compare(self.img, (self.copy,), self.spec)
        self.assertEqual(_T.effect_text(("set", "rcx", ("imm", 42))), "set rcx imm:0x2a")
        for bad_eff in (("set", True), ("set", 1.5), ("set", [1]), ["set", "rcx"]):
            with self.assertRaises(_T.EvidenceError):
                _T.effect_text(bad_eff)
        self.assertEqual(_T.tsv([("a", 1)]), "a\t1\n")
        for bad_rows in ("ab", [("a", 1.5)], [("a", True)]):
            with self.assertRaises(_T.EvidenceError):
                _T.tsv(bad_rows)
        with self.assertRaises(_T.EvidenceError):
            _T.rust_enum(self.spec, [])
        with self.assertRaises(_T.EvidenceError):
            _T.build(123)
        with self.assertRaises(_T.DecodeError):
            _T.decode_copy(self.img, self.start + 1)


if __name__ == '__main__':
    unittest.main()
