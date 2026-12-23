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



class ExactTypeControls(unittest.TestCase):
    def test_serialize_helpers_exact(self):
        class Tag(int):
            pass
        class Spec(dict):
            pass
        class Rows(list):
            pass
        spec = tool.default_spec()
        self.assertEqual(tool.wire_name(spec, "Order"), "order")
        self.assertEqual(tool.spec_serialize(spec, 0x86)[2], "Noop")
        self.assertEqual(tool.tags_for(2, 0x86), list(range(0x86)) + [0x86, 0x87, 0x88])
        self.assertEqual(tool.tsv([("a", 1)]), "a\t1\n")
        img = tool.Image(b"\x00\x01\x02\x03", secs=[{"address": 0x1000, "size": 4, "offset": 0}], fdes={})
        self.assertEqual(img.read(0x1001, 2), b"\x01\x02")
        self.assertEqual(img.patched(0x1000, b"\xff").read(0x1000, 1), b"\xff")
        for fn, args in ((tool.wire_name, (Spec(spec), "Order")),
                         (tool.wire_name, (spec, b"Order")),
                         (tool.spec_serialize, (spec, True)),
                         (tool.spec_serialize, (spec, Tag(0x86))),
                         (tool.spec_serialize, (spec, 0x86, True)),
                         (tool.tags_for, (True, 0x86)),
                         (tool.tags_for, (2, 134.0)),
                         (tool.tsv, ((("a",),),)),
                         (tool.tsv, (Rows([("a",)]),)),
                         (img.read, (True, 1)),
                         (img.read, (0x1000, 1.0)),
                         (img.patched, (0x1000, bytearray(b"\xff"))),
                         (img.patched, (Tag(0x1000), b"\xff"))):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)
        with self.assertRaisesRegex(ValueError, "exact"):
            tool.Image(bytearray(b"\x00"), secs=[], fdes={})
        with self.assertRaisesRegex(ValueError, "exact"):
            tool.Image(b"\x00", secs=(), fdes={})

    def test_serialize_tag_words_exact_u64(self):
        # The tag is one exact u64 first word on both sides of
        # the dispatch: bool/subclass/negative/wider spellings
        # refuse instead of naming the default/Noop arm or
        # outside-table, before any spec/copy field is read.
        class Tag(int):
            pass
        class Copy(dict):
            pass
        spec = tool.default_spec()
        copy = {"base": 0x86, "default": 0, "entries": [0x1000],
                "arms": {0x1000: ((("Action", "Noop", "type", "noop"),
                                   "-", "NoopAction", 0x2000), [])}}
        self.assertEqual(tool.byte_serialize(None, copy, 0x86),
                         (0, "Action", "Noop", "type", "noop", "-", "NoopAction"))
        self.assertEqual(tool.byte_serialize(None, copy, 0)[2], "Noop")
        self.assertEqual(tool.byte_serialize(None, copy, 0x87), ("outside-table",))
        self.assertEqual(tool.spec_serialize(spec, 0)[2], "VoteGlobal")
        self.assertEqual(tool.spec_serialize(spec, tool.U64), ("outside-table",))
        for bad in (True, Tag(0x86), 134.0, "134", -1, 1 << 64, (1 << 64) + 0x86):
            with self.assertRaisesRegex(ValueError, "exact"):
                tool.byte_serialize(None, copy, bad)
            with self.assertRaisesRegex(ValueError, "exact"):
                tool.spec_serialize(spec, bad)
        with self.assertRaisesRegex(ValueError, "exact"):
            tool.byte_serialize(None, Copy(copy), 0x86)
        # A bad tag refuses before the spec/copy is read at all.
        with self.assertRaisesRegex(ValueError, "exact"):
            tool.byte_serialize(None, {}, -1)
        with self.assertRaisesRegex(ValueError, "exact"):
            tool.spec_serialize({}, -1)

    def test_image_span_exact_u64(self):
        # Exact-int type alone let a negative size shrink the
        # section test: read(0x1000, -1) returned data[0:-1]
        # instead of refusing, and an over-qword va/size fell
        # through to the unmapped error.  Genuine spans, the
        # empty span at the section end included, are unchanged.
        img = tool.Image(b"\x00\x01\x02\x03", secs=[{"address": 0x1000, "size": 4, "offset": 0}], fdes={})
        self.assertEqual(img.read(0x1000, 4), b"\x00\x01\x02\x03")
        self.assertEqual(img.read(0x1004, 0), b"")
        self.assertEqual(img.file_offset(0x1004, 0), 4)
        for fn, args in ((img.read, (0x1000, -1)),
                         (img.read, (0x1002, -1)),
                         (img.read, (-1, 1)),
                         (img.read, (0x1000, 1 << 64)),
                         (img.read, ((1 << 64) + 0x1000, 1)),
                         (img.file_offset, (tool.U64, 2)),
                         (img.patched, (-1, b"\xff"))):
            with self.assertRaisesRegex(ValueError, "exact"):
                fn(*args)


class DeletedFieldControls(unittest.TestCase):
    def _image(self):
        img = tool.Image.__new__(tool.Image)
        img.data = bytes(0x100)
        img.secs = [{"name": ".text", "type": 1, "flags": 6,
                     "address": 0x1000, "offset": 0, "size": 0x100}]
        img.fdes = {}
        return img
    def test_deleted_image_fields_refused(self):
        self.assertEqual(self._image().file_offset(0x1000, 4), 0)
        self.assertEqual(self._image().read(0x1000, 4), bytes(4))
        self.assertEqual(self._image().patched(0x1000, b"\x90").data[0], 0x90)
        for field, call in (("secs", lambda i: i.file_offset(0x1000, 4)),
                            ("data", lambda i: i.read(0x1000, 4)),
                            ("secs", lambda i: i.read(0x1000, 4)),
                            ("data", lambda i: i.patched(0x1000, b"\x90")),
                            ("secs", lambda i: i.patched(0x1000, b"\x90")),
                            ("fdes", lambda i: i.patched(0x1000, b"\x90"))):
            img = self._image()
            delattr(img, field)
            with self.assertRaises(ValueError):
                call(img)


class PinnedConstants2315Test(unittest.TestCase):
    def test_tampered_pinned_constants_refused_2315(self):
        # VARIANTS=() / SPEC={} spelled default_spec with no
        # variant order or enum fields; RENAMES={} spelled
        # Bole as 'bole'; SUFFIX_ACTION/UNIT/PAYLOAD_AT_ZERO/
        # INLINED emptied spelled the wire-name/unit/payload
        # rules empty; U64=255 refused a genuine tag word
        # above a byte.
        spec = tool.default_spec()
        saved = {name: getattr(tool, name) for name in (
            'SPEC', 'VARIANTS', 'SUFFIX_ACTION', 'RENAMES', 'UNIT',
            'PAYLOAD_AT_ZERO', 'INLINED', 'U64')}
        try:
            for field, bad, call in (
                    ('SPEC', {}, tool.default_spec),
                    ('VARIANTS', (), tool.default_spec),
                    ('SUFFIX_ACTION', frozenset(), tool.default_spec),
                    ('RENAMES', {}, tool.default_spec),
                    ('UNIT', frozenset(), tool.default_spec),
                    ('PAYLOAD_AT_ZERO', frozenset(),
                     tool.default_spec),
                    ('INLINED', {}, tool.default_spec),
                    ('U64', 255,
                     lambda: tool.spec_serialize(spec, 0x86))):
                setattr(tool, field, bad)
                try:
                    with self.assertRaisesRegex(
                            ValueError, 'not the pinned value'):
                        call()
                finally:
                    setattr(tool, field, saved[field])
        finally:
            for name, value in saved.items():
                setattr(tool, name, value)
        spec = tool.default_spec()
        self.assertEqual(spec['niche_base'], 0x86)
        self.assertEqual(len(spec['variants']), 92)
        self.assertEqual(spec['variants'][0], 'Noop')
        self.assertEqual(tool.wire_name(spec, 'Bole'), 'borrowLend')
        self.assertEqual(tool.spec_serialize(spec, 0x86)[2], 'Noop')
        self.assertEqual(tool.spec_serialize(spec, tool.U64),
                         ('outside-table',))

if __name__ == '__main__':
    unittest.main()
