import hashlib
import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / 'tools' / 're010_tag_or_content_key_115.py'
PACKET = ROOT / 'research' / 'work-items' / 'RE-010-tag-or-content-key-115'

spec = importlib.util.spec_from_file_location('re010_tag_or_content_key_115', TOOL)
t = importlib.util.module_from_spec(spec)
spec.loader.exec_module(t)

DATA = t.BINARY.read_bytes()
IMG = t.Image(DATA)
ANCHOR = t.Fn(IMG, t.FUNCS[0])
FNS = [ANCHOR] + [t.Fn(IMG, s, ANCHOR) for s in t.FUNCS[1:]]
BASE = t.base_cases()


class KeyReaderTest(unittest.TestCase):
    def test_digest_is_checked(self):
        bad = bytearray(DATA[:4096])
        with self.assertRaises(ValueError):
            t.Image(bytes(bad))

    def test_copies_share_layout_and_roles(self):
        for f in FNS:
            self.assertEqual(f.end - f.start, t.SIZE)
            self.assertEqual(len(f.insns), len(ANCHOR.insns))
            self.assertEqual(sorted(set(f.role.values())), sorted(set(ANCHOR.role.values())))
            self.assertEqual(f.table_rows(IMG), ANCHOR.table_rows(IMG))

    def test_not_a_function_start_is_rejected(self):
        with self.assertRaises(t.Fault):
            t.Fn(IMG, t.FUNCS[0] + 1)
        with self.assertRaises(t.Fault):
            t.Fn(IMG, t.CALLERS[0], ANCHOR)

    def test_every_copy_matches_the_reconstruction(self):
        sample = BASE[::4] + t.throw_cases(IMG, ANCHOR, BASE[::97])
        for f in FNS:
            bad, insns, _ = t.compare(IMG, f, sample)
            self.assertEqual(bad, [], hex(f.start))
            self.assertGreater(len(insns), 500)

    def test_wrong_models_are_rejected(self):
        for v in ('depth_le1', 'str_err_is_str', 'fresh_data_full', 'no_consume_short_len', 'nil_is_unit'):
            bad, _, _ = t.compare(IMG, ANCHOR, BASE, v)
            self.assertTrue(bad, v)

    def test_corrupted_images_are_rejected(self):
        picks = [m for m in t.IMAGE_MUTANTS if m[0] in (0x1a7e22b, 0x1a7e3fc, 0x1a7e7a6) or m[1] == 'swap'][:5]
        self.assertEqual(len(picks), 5)
        for m in picks:
            self.assertGreater(t.run_mutant(IMG, ANCHOR, m, BASE), 0, m[3])

    def test_evidence_rows_regenerate(self):
        m = t.Machine(IMG, ANCHOR)
        rows = (PACKET / 'cases.tsv').read_text().splitlines()[1:]
        self.assertEqual(len(rows), len(BASE))
        for n in range(0, len(BASE), 37):
            c = BASE[n]
            r = m.run(c)
            want = '\t'.join([str(n)] + t.case_row(c) + [r[0], r[1], t.calls_text(r[2]), r[3]])
            self.assertEqual(rows[n], want)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-tag-or-content-key-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'call_sites.tsv', 'cases.tsv', 'coverage.tsv', 'dispatch.tsv', 'functions.tsv', 'lsda.tsv', 'mutants.tsv', 'summary.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            h, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), h, name)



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
        self.assertEqual(len(t.pattern('a', n=4)), 4)
        self.assertEqual(t.sx(0xFF, 8), -1)
        self.assertEqual(len(t.h16(b'a')), 16)
        self.assertEqual(t.hx(5), '0x5')
        self.assertEqual(t.case_row({'buf': b'a', 'peek': None, 'name': b'type', 'flag': 1, 'depth': 2}), ['61', '-', '74797065', '1', '0x2', 'ok:0:21', 'alloc_ok', '-'])
        self.assertEqual(t.calls_text([('a', 'b')]), 'a/b')
        for fn, args in ((lambda: t.pattern('a', n=True), ()),
                         (lambda: t.pattern('a', n=Va(4)), ()),
                         (t.sx, (True, 8)),
                         (t.sx, (1, Va(8))),
                         (t.h16, (Blob(b'a'),)),
                         (t.h16, (Buf(b'a'),)),
                         (t.hx, (True,)),
                         (t.hx, (Va(5),)),
                         (t.case_row, (Map({'buf': b'a', 'peek': None, 'name': b'type', 'flag': 1, 'depth': 2}),)),
                         (t.calls_text, (Keys([('a', 'b')]),)),
                         (t.calls_text, (Got([('a', 'b')]),))):
            with self.assertRaisesRegex(ValueError, 'exact'):
                fn(*args)

class ImageOffGuard(unittest.TestCase):
    def test_off_requires_exact_int_va_and_n(self):
        img = object.__new__(t.Image)
        img.data = bytes(32)
        img.secs = [{"address": 0x1000, "offset": 0, "size": 16, "type": 1}]
        self.assertEqual(img.off(0x1000), 0)
        self.assertEqual(img.off(0x100F, 1), 15)
        for va, n in ((float(0x1000), 1), (True, 1), ("4096", 1),
                      (0x1000, 1.0), (0x1000, True), (0x1000, "1")):
            with self.assertRaises(ValueError):
                img.off(va, n)


if __name__ == '__main__':
    unittest.main()
