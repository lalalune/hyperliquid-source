"""Identity tests for tools/re009_indexed_artifact_content_115.py.

The pinned node #115 capture is not in this checkout, so the committed
packet is the control: its manifest, summary, TSV census and render
round-trip recompute exactly, the pure-Python models reproduce every
recorded case count and negative-control catch count, and a synthetic
ELF plus real local ELF images exercise the image/decoder/interpreter.
Every malformed spelling the old reader aliased must raise Reject.
"""
import copy
import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import re009_indexed_artifact_content_115 as tool  # noqa: E402

PACKET = ROOT / 'research/work-items/RE-009-indexed-artifact-content-codec-115'
RENDER_FILES = {
    'summary': 'summary.json', 'functions': 'functions.tsv',
    'instructions': 'instructions.tsv', 'pools': 'name-pools.tsv',
    'tables': 'jump-tables.tsv', 'callees': 'callees.tsv',
    'ident': 'ident-cases.tsv', 'seed': 'seed-cases.tsv',
    'enum': 'enum-cases.tsv', 'entry': 'entry-cases.tsv',
    'negatives': 'negative-controls.tsv',
}


def synthetic_elf(text=b'\x48\x89\xf8\xc3' + b'\xcc' * 28, rela=b''):
    names = b'\x00.text\x00.rela.dyn\x00.shstrtab\x00'
    hdr = bytearray(64)
    hdr[:6] = b'\x7fELF\x02\x01'
    hdr[6] = 1
    struct.pack_into('<HHIQQQIHHHHHH', hdr, 16, 2, 0x3e, 1, 0x1000, 0, 0, 0, 64, 0, 0, 64, 4, 3)
    body = bytes(hdr) + text
    rela_off = len(body)
    body += rela
    names_off = len(body)
    body += names
    shoff = len(body)

    def sh(name, typ, flags, addr, off, size):
        return struct.pack('<IIQQQQIIQQ', name, typ, flags, addr, off, size, 0, 0, 1, 0)
    body += sh(0, 0, 0, 0, 0, 0)
    body += sh(1, 1, 6, 0x1000, 64, len(text))
    body += sh(7, 4, 2, 0x2000, rela_off, len(rela))
    body += sh(17, 3, 0, 0, names_off, len(names))
    out = bytearray(body)
    struct.pack_into('<Q', out, 40, shoff)
    return bytes(out)


def packet_result():
    result = {'summary': json.loads((PACKET / 'summary.json').read_text()),
              'mismatches': []}
    for key, name in RENDER_FILES.items():
        if key == 'summary':
            continue
        lines = (PACKET / name).read_text().splitlines()
        result[key] = [tuple(line.split('\t')) for line in lines[1:]]
    return result


class IdentityTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rela = (struct.pack('<QQq', 0x2000, 8, 0x1000)
                    + struct.pack('<QQq', 0x2010, 8, 0x1004))
        cls.data = synthetic_elf(rela=cls.rela)
        cls.image = tool.Image(cls.data)
        cls.result = packet_result()
        cls.summary = cls.result['summary']

    # ---------------------------------------------------------- controls
    def test_packet_manifest_and_render_round_trip(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-indexed-artifact-content-codec-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'callees.tsv', 'entry-cases.tsv', 'enum-cases.tsv', 'functions.tsv', 'ident-cases.tsv', 'instructions.tsv', 'jump-tables.tsv', 'name-pools.tsv', 'negative-controls.tsv', 'seed-cases.tsv', 'summary.json'])
        listed = {}
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            listed[name] = digest
        present = sorted(p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256')
        self.assertEqual(sorted(listed), present)
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest)
        rendered = tool.render(self.result)
        self.assertEqual(sorted(rendered), sorted(RENDER_FILES.values()))
        for name, text in rendered.items():
            self.assertEqual((PACKET / name).read_bytes(), text.encode(), name)
        self.assertEqual(self.summary['target_sha256'], tool.SHA115)
        self.assertEqual(self.summary['names'], [n.decode() for n in tool.NAMES])
        self.assertEqual(self.summary['type_name'], tool.TYPE_NAME.decode())
        self.assertEqual(self.summary['mismatches'], 0)

    def test_packet_census(self):
        s = self.summary
        self.assertEqual((s['functions'], s['instructions'], s['ident_cases'], s['seed_cases'],
                          s['enum_cases'], s['entry_cases'], s['negative_controls'],
                          s['negatives_caught']), (10, 1091, 862, 3448, 480, 1598, 14, 14))
        functions = self.result['functions']
        want = [(str(fam), role, '0x%x' % tool.FAMILIES[fam][role])
                for fam in (1, 2) for role in tool.ROLES]
        self.assertEqual([row[:3] for row in functions], want)
        extents = {(row[0], row[1]): (int(row[2], 16), int(row[2], 16) + int(row[3]))
                   for row in functions}
        self.assertTrue(all(int(row[3]) > 0 for row in functions))
        pools = self.result['pools']
        self.assertEqual([row[5] for row in pools if row[1] == 'variants'],
                         [n.decode() for n in tool.NAMES] * 2)
        fields = {}
        for row in pools:
            if row[1].startswith('fields:'):
                fields.setdefault(row[1], []).append(row[5])
        self.assertEqual(fields['fields:VisorMetadata'], ['bh'])
        self.assertEqual(fields['fields:NodeArtifact'], ['vts', 'hf', 'oqf'])
        tables = self.result['tables']
        self.assertEqual(len(tables), 34)
        for fam, role, _table, _index, target in tables:
            lo, hi = extents[(fam, role)]
            self.assertTrue(lo < int(target, 16) < hi, (fam, role, target))
        for key in ('ident', 'seed', 'enum', 'entry'):
            self.assertTrue(all(row[-1] == 'match' for row in self.result[key]), key)
        negatives = self.result['negatives']
        self.assertEqual([(row[0], row[1]) for row in negatives],
                         [(level, label) for level, label, _fn in tool.NEGATIVES])
        self.assertTrue(all(row[3] == 'caught' and int(row[2]) > 0 for row in negatives))
        self.assertEqual(len(self.result['callees']), 86)
        self.assertEqual(len(self.result['instructions']), 1091)

    def test_models_reproduce_recorded_cases(self):
        texts = tool.name_inputs()
        self.assertEqual((len(texts), len(set(texts))), (431, 431))
        self.assertEqual((len(tool.enum_inputs()), len(tool.object_inputs()),
                          len(tool.entry_inputs())), (240, 157, 799))
        for fam in (1, 2):
            for text in texts:
                res, calls = tool.r_ident(text, fam)
                if text in tool.NAMES:
                    self.assertEqual((res, calls), (('ok', tool.NAMES.index(text)), []))
                else:
                    self.assertEqual(res[0], 'err')
                    self.assertEqual(calls[0][0], 'unknown_variant')
            for text, cap, value, outcome in tool.enum_inputs():
                out, calls = tool.r_enum(text, cap, value, outcome, fam)
                self.assertEqual(len(out), tool.OUT_SIZE)
                self.assertEqual(tool.norm(calls), calls)
            for word, text in tool.entry_inputs():
                out, calls = tool.r_entry(word, text, fam)
                self.assertEqual(len(out), tool.OUT_SIZE)
        # Offline model-vs-wrong-model catch counts equal the packet's
        # interpreter-vs-wrong-model counts, case for case in aggregate.
        caught = {}
        for level, label, fn in tool.NEGATIVES:
            n = 0
            for fam in (1, 2):
                if level == 'ident':
                    n += sum(tool.r_ident(t, fam) != fn(t, fam) for t in texts)
                elif level == 'seed':
                    n += sum(tool.r_seed(t, cap, value, fam) != fn(t, cap, value, fam)
                             for t in texts[:40] for cap in (0, len(t) + 8)
                             for value in (tool.NONE_VALUE, 0x8000000000000002))
                elif level == 'enum':
                    n += sum(tool.r_enum(*case, fam) != fn(*case, fam)
                             for case in tool.enum_inputs())
                else:
                    n += sum(tool.r_entry(w, t, fam) != fn(w, t, fam)
                             for w, t in tool.entry_inputs())
            caught[label] = n
        self.assertEqual(caught, {row[1]: int(row[2]) for row in self.result['negatives']})

    def test_model_boundaries(self):
        self.assertEqual(tool.value_kind(1 << 63 | 3), 3)
        self.assertEqual(tool.value_kind(0), 5)
        self.assertEqual(tool.value_kind((1 << 63) - 1), 5)
        self.assertEqual(tool.r_table_free(0), [])
        self.assertEqual(tool.r_table_free(1),
                         [('dealloc', '0x%x' % (tool.CTRL_BASE - 0x10), 0x22, 0)])
        self.assertEqual(tool.r_table_free(0xffffffffffffffef), [('panic', 'mask_too_large')])
        self.assertEqual(tool.r_table_free(tool.MASK), [('panic', 'mask_all_ones')])
        self.assertEqual(tool.r_table_free(0xffffffffffffffee)[0][0], 'dealloc')
        for idx in range(5):
            for outcome in ('ok0', 'ok1', 'err'):
                self.assertEqual(len(tool.arm_result(idx, outcome)), 0xb0)
        self.assertEqual(tool.arm_result(0, 'err')[0], 1)
        self.assertEqual(struct.unpack('<Q', tool.arm_result(2, 'ok1')[:8])[0], 1)
        self.assertEqual(tool.pattern(7, 0x40), tool.pattern(7, 0x40))
        self.assertEqual(tool.esc(b''), '-')
        self.assertEqual(tool.describe(b'NodeMetadata'), b'NodeMetadata'.hex())
        self.assertEqual(tool.describe(((), 0, 'ok0')), 'map[-] mask=0x0 arm=ok0')
        self.assertEqual(tool.norm([['a', 1]]), [('a', 1)])
        self.assertEqual(tool.u64(-1), tool.MASK)  # masking is the semantics
        self.assertEqual(tool.sx(0xff, 8), -1)

    def test_synthetic_image_decoder_machine(self):
        img = self.image
        self.assertEqual(img.read(0x1000, 4), b'\x48\x89\xf8\xc3')
        self.assertEqual(img.relative_addends({0x2000, 0x2010}),
                         {0x2000: (96, 0x1000), 0x2010: (120, 0x1004)})
        self.assertEqual(img.relative_addends(frozenset({0x2000})), {0x2000: (96, 0x1000)})
        rows = tool.linear(img, 0x1000, 0x1004)
        self.assertEqual([(r.va, r.op) for r in rows], [(0x1000, 'mov'), (0x1003, 'ret')])
        pool_text = (b'\x00' * 8 + struct.pack('<Q', 4) + b'\x00' * 8
                     + struct.pack('<Q', 3) + b'NodeVis' + b'\xcc' * 9)
        pool_rela = (struct.pack('<QQq', 0x1000, 8, 0x1020)
                     + struct.pack('<QQq', 0x1010, 8, 0x1024))
        pool_img = tool.Image(synthetic_elf(text=pool_text, rela=pool_rela))
        pool = tool.decode_pool(pool_img, 0x1000, 2)
        self.assertEqual(pool, [(0x1000, 0x1020, b'Node'), (0x1010, 0x1024, b'Vis')])
        # mov rax,rdi; add rax,rsi; call stub; ret  /  inline: add rax,1; ret
        text = (b'\x48\x89\xf8\x48\x01\xf0\xe8\xf5\x0f\x00\x00\xc3'
                + b'\xcc' * 4 + b'\x48\x83\xc0\x01\xc3' + b'\xcc' * 27)
        img2 = tool.Image(synthetic_elf(text=text, rela=self.rela))
        seen = []

        def stub(m, args):
            seen.append(args)
            return 43
        m = tool.Machine(img2, {0x2000: stub})
        m.regs[7], m.regs[6] = 40, 2
        m.run(0x1000)
        self.assertEqual(m.regs[0], 43)
        self.assertEqual(seen[0][:2], (40, 2))
        self.assertEqual(m.calls[0][1], 0x2000)
        m2 = tool.Machine(img2, {}, inline=(0x1010,))
        m2.regs[0] = 41
        m2.run(0x1010)
        self.assertEqual(m2.regs[0], 42)
        # jump-table shape from validated rows
        def insn(va, op, rm=None):
            return tool.Insn(va=va, length=4, raw=b'\x90' * 4, op=op, w=True, size=8, rm=rm)
        rows = [insn(0x1000, 'lea', ('mem', None, None, 1, 0x3000, True)),
                insn(0x1004, 'movsxd'), insn(0x1008, 'add'), insn(0x100c, 'jmpind')]
        self.assertEqual(tool.jump_table(img, rows), 0x3000)

    def test_real_elf_controls(self):
        for path in ('/bin/ls', sys.executable):
            data = Path(path).read_bytes()
            fdes = tool.fde_map(data)
            self.assertGreater(len(fdes), 50, path)
            self.assertTrue(all(start < end for start, end in fdes.items()), path)
        image = tool.Image(Path('/bin/ls').read_bytes())
        text = [s for s in image.secs if s['name'] == '.text']
        self.assertEqual(len(text), 1)
        self.assertEqual(len(image.read(text[0]['address'], 16)), 16)

    def test_tables_validate(self):
        self.assertTrue(tool._validate_tables())
        families = copy.deepcopy(tool.FAMILIES)
        families[1]['ident'] = families[1]['seed']
        with self.assertRaises(tool.Reject):
            tool._validate_tables(families=families)
        families = copy.deepcopy(tool.FAMILIES)
        del families[2]['pool']
        with self.assertRaises(tool.Reject):
            tool._validate_tables(families=families)
        with self.assertRaises(tool.Reject):
            tool._validate_tables(shapes=[('flag', 2, 8, 8, 999)] * 5)
        with self.assertRaises(tool.Reject):
            tool._validate_tables(families={1: tool.FAMILIES[1]})

    # ---------------------------------------------------------- rejects
    def assertRejects(self, cases):
        for label, fn in cases:
            with self.subTest(label=label):
                with self.assertRaises(tool.Reject):
                    fn()

    def test_scalar_identity_rejects(self):
        self.assertRejects([
            ('u64 bool', lambda: tool.u64(True)),
            ('u64 float', lambda: tool.u64(1.9)),
            ('u64 str', lambda: tool.u64('1')),
            ('sx bool value', lambda: tool.sx(True, 8)),
            ('sx bool bits', lambda: tool.sx(1, True)),
            ('sx bits 7', lambda: tool.sx(1, 7)),
            ('value_kind negative', lambda: tool.value_kind(-1)),
            ('value_kind bool', lambda: tool.value_kind(True)),
            ('value_kind float', lambda: tool.value_kind(1.5)),
            ('table_free bool', lambda: tool.r_table_free(True)),
            ('table_free negative', lambda: tool.r_table_free(-1)),
            ('table_free float', lambda: tool.r_table_free(1.0)),
            ('pattern seed alias', lambda: tool.pattern(256, 4)),
            ('pattern negative n', lambda: tool.pattern(1, -1)),
            ('pattern bool seed', lambda: tool.pattern(True, 4)),
            ('arm bool idx', lambda: tool.arm_result(True, 'ok0')),
            ('arm idx 5', lambda: tool.arm_result(5, 'ok0')),
            ('arm outcome ok9', lambda: tool.arm_result(2, 'ok9')),
            ('arm outcome empty', lambda: tool.arm_result(2, '')),
            ('arm outcome errx', lambda: tool.arm_result(0, 'errx')),
            ('esc str', lambda: tool.esc('ab')),
            ('esc none', lambda: tool.esc(None)),
            ('norm str', lambda: tool.norm('ab')),
            ('norm bool cell', lambda: tool.norm([('a', True)])),
            ('describe junk', lambda: tool.describe(5)),
            ('describe negative mask', lambda: tool.describe(((), -1, 'ok0'))),
        ])

    def test_image_decoder_rejects(self):
        img = tool.Image(self.data)
        poisoned = tool.Image(self.data)
        poisoned.cache[0x1000] = 'junk'
        wrong_va = tool.Image(self.data)
        wrong_va.cache[0x1000] = tool.Insn(va=0x1003, length=1, raw=b'\xc3',
                                           op='ret', w=False, size=4)
        self.assertRejects([
            ('image bytearray', lambda: tool.Image(bytearray(self.data))),
            ('image str', lambda: tool.Image('x')),
            ('image not elf', lambda: tool.Image(b'x' * 128)),
            ('read bool va', lambda: img.read(True, 4)),
            ('read float va', lambda: img.read(4096.0, 4)),
            ('read negative n', lambda: img.read(0x1000, -1)),
            ('read zero n', lambda: img.read(0x1000, 0)),
            ('read bool n', lambda: img.read(0x1000, True)),
            ('section_of str', lambda: img.section_of('x')),
            ('relative list', lambda: img.relative_addends([0x2000])),
            ('relative str', lambda: img.relative_addends('x')),
            ('relative bool slot', lambda: img.relative_addends({True})),
            ('rela trailing bytes', lambda: tool.Image(synthetic_elf(
                rela=struct.pack('<QQq', 0x2000, 8, 0x1000) + b'XYZ'))),
            ('rela negative addend', lambda: tool.Image(synthetic_elf(
                rela=struct.pack('<QQq', 0x2000, 8, -5))).relative_addends({0x2000})),
            ('insn empty', lambda: tool.Insn()),
            ('insn bogus kw', lambda: tool.Insn(va=0x1000, length=1, raw=b'\xc3', op='ret',
                                                w=False, size=4, bogus=1)),
            ('insn str va', lambda: tool.Insn(va='x', length=1, raw=b'\xc3', op='ret',
                                              w=False, size=4)),
            ('insn raw length', lambda: tool.Insn(va=0x1000, length=2, raw=b'\xc3', op='ret',
                                                  w=False, size=4)),
            ('insn unknown op', lambda: tool.Insn(va=0x1000, length=1, raw=b'\xc3', op='hlt',
                                                  w=False, size=4)),
            ('decode bool va', lambda: tool.decode(img, True)),
            ('decode float va', lambda: tool.decode(img, 4096.0)),
            ('decode junk image', lambda: tool.decode('x', 0x1000)),
            ('decode cache poison', lambda: tool.decode(poisoned, 0x1000)),
            ('decode cache wrong va', lambda: tool.decode(wrong_va, 0x1000)),
            ('decode prefix flood', lambda: tool.decode(
                tool.Image(synthetic_elf(text=b'\x66' * 20 + b'\xc3' + b'\xcc' * 11,
                                         rela=self.rela)), 0x1000)),
            ('decode dup prefix', lambda: tool.decode(
                tool.Image(synthetic_elf(text=b'\x66\x66\x0f\xd7\xc8\xc3' + b'\xcc' * 26,
                                         rela=self.rela)), 0x1000)),
            ('decode mixed prefix', lambda: tool.decode(
                tool.Image(synthetic_elf(text=b'\x66\xf3\x0f\x6f\x06\xc3' + b'\xcc' * 26,
                                         rela=self.rela)), 0x1000)),
            ('linear reversed', lambda: tool.linear(img, 0x1010, 0x1000)),
            ('linear empty', lambda: tool.linear(img, 0x1000, 0x1000)),
            ('pool count zero', lambda: tool.decode_pool(img, 0x2000, 0)),
            ('pool count negative', lambda: tool.decode_pool(img, 0x2000, -1)),
            ('pool count bool', lambda: tool.decode_pool(img, 0x2000, True)),
            ('jump rows junk', lambda: tool.jump_table(img, ['x'] * 4)),
            ('jump rows empty', lambda: tool.jump_table(img, [])),
            ('fde_map str', lambda: tool.fde_map('x')),
            ('fde_map bytearray', lambda: tool.fde_map(bytearray(self.data))),
        ])

    def test_machine_rejects(self):
        img = self.image
        m = tool.Machine(img, {})
        poisoned = tool.Machine(img, {})
        poisoned.regs[7] = 'x'
        bad_stub = tool.Machine(img, {0x2000: lambda mm, args: 'x'})
        text = b'\xe8\xfb\x0f\x00\x00\xc3' + b'\xcc' * 26
        img2 = tool.Image(synthetic_elf(text=text, rela=self.rela))
        bad_stub.image = img2
        self.assertRejects([
            ('stubs list', lambda: tool.Machine(img, [])),
            ('stub not callable', lambda: tool.Machine(img, {0x2000: 1})),
            ('stub bad key', lambda: tool.Machine(img, {'x': lambda mm, a: 0})),
            ('inline str', lambda: tool.Machine(img, {}, inline='ab')),
            ('inline int', lambda: tool.Machine(img, {}, inline=5)),
            ('inline bool', lambda: tool.Machine(img, {}, inline=(True,))),
            ('store negative', lambda: m.store(tool.IN_BASE, -1, 8)),
            ('store bool', lambda: m.store(tool.IN_BASE, True, 8)),
            ('store width 3', lambda: m.store(tool.IN_BASE, 1, 3)),
            ('store overflow value', lambda: m.store(tool.IN_BASE, 256, 1)),
            ('store float addr', lambda: m.store(1.5, 1, 8)),
            ('load negative width', lambda: m.load(tool.IN_BASE, -1)),
            ('load zero width', lambda: m.load(tool.IN_BASE, 0)),
            ('ea junk rm', lambda: m.ea(('reg', 0))),
            ('get size 3', lambda: m.get(('reg', 0), 3)),
            ('get reg 99', lambda: m.get(('reg', 99), 8)),
            ('put negative', lambda: m.put(('reg', 0), -1, 8)),
            ('setflags int cf', lambda: m.setflags(0, 8, cf=1)),
            ('run str entry', lambda: tool.Machine(img, {}).run('x')),
            ('run bool limit', lambda: tool.Machine(img, {}).run(0x1000, limit=True)),
            ('run zero limit', lambda: tool.Machine(img, {}).run(0x1000, limit=0)),
            ('run no stubs', lambda: tool.Machine(img, None).run(0x1000)),
            ('run poisoned regs', lambda: poisoned.run(0x1000)),
            ('stub str return', lambda: bad_stub.run(0x1000)),
            ('log junk', lambda: tool.Log('x')),
            ('log text float', lambda: tool.Log(m).text(1.5, 1)),
            ('make_stubs fam 3', lambda: tool.make_stubs(3, tool.Log(m), {})),
            ('make_stubs case list', lambda: tool.make_stubs(1, tool.Log(m), [])),
            ('make_stubs case extra', lambda: tool.make_stubs(1, tool.Log(m), {'x': 1})),
            ('make_stubs bad outcome', lambda: tool.make_stubs(
                1, tool.Log(m), {'outcome': 'ok9'})),
        ])

    def test_model_rejects(self):
        self.assertRejects([
            ('ident str text', lambda: tool.r_ident('NodeMetadata', 1)),
            ('ident bool fam', lambda: tool.r_ident(b'NodeMetadata', True)),
            ('ident fam 3', lambda: tool.r_ident(b'Nope', 3)),
            ('ident names str', lambda: tool.r_ident(b'N', 1, names='Node')),
            ('ident names dup', lambda: tool.r_ident(b'N', 1, names=(b'N', b'N'))),
            ('seed bool cap', lambda: tool.r_seed(b'NodeMetadata', True, tool.NONE_VALUE, 1)),
            ('seed negative cap', lambda: tool.r_seed(b'NodeMetadata', -1, tool.NONE_VALUE, 1)),
            ('seed negative value', lambda: tool.r_seed(b'Nope', 0, -1, 1)),
            ('seed junk ident', lambda: tool.r_seed(b'NodeMetadata', 0, 0, 1, ident=1)),
            ('seed poison ident', lambda: tool.r_seed(
                b'NodeMetadata', 0, 0, 1, ident=lambda t, f: (('ok', 99), []))),
            ('enum ok9', lambda: tool.r_enum(b'HotfixMetadata', 0, 0x10, 'ok9', 1)),
            ('enum junk shapes', lambda: tool.r_enum(
                b'NodeMetadata', 0, 0x10, 'ok0', 1, shapes=[('flag', 2, 8, 8, 999)] * 5)),
            ('enum poison seed', lambda: tool.r_enum(
                b'NodeMetadata', 0, 0x10, 'ok0', 1, seed=lambda *a: (('ok', 0, 'x'), []))),
            ('object entries str', lambda: tool.r_object('x', 0, 'ok0', 1)),
            ('object entry short', lambda: tool.r_object(((b'NodeMetadata', 0),), 0, 'ok0', 1)),
            ('object negative mask', lambda: tool.r_object((), -1, 'ok0', 1)),
            ('entry bool word', lambda: tool.r_entry(True, b'', 1)),
            ('entry object bytes', lambda: tool.r_entry(0x10, b'NodeMetadata', 1)),
            ('entry string tuple', lambda: tool.r_entry((1 << 63) | 3, ((), 0, 'ok0'), 1)),
            ('entry junk enum', lambda: tool.r_entry((1 << 63) | 3, b'NodeMetadata', 1, enum=1)),
            ('wrong casefold str', lambda: tool.wrong_ident_casefold('nodemetadata', 1)),
            ('wrong map junk', lambda: tool.wrong_map_first_key_wins(0x10, b'x', 1)),
        ])

    def test_run_entry_points_reject(self):
        img = self.image
        m = tool.Machine(img, {})
        self.assertRejects([
            ('new_machine fam 3', lambda: tool.new_machine(img, 3, {}, ())),
            ('put_text str', lambda: tool.put_text(m, 'NodeMetadata')),
            ('put_text too long', lambda: tool.put_text(m, b'x' * tool.KEY_STRIDE)),
            ('put_access bool cap', lambda: tool.put_access(
                m, tool.VALUE_BASE, b'NodeMetadata', True, 0)),
            ('put_access bad base', lambda: tool.put_access(m, 0x10, b'x', 0, 0)),
            ('run_ident str', lambda: tool.run_ident(img, 1, 'NodeMetadata')),
            ('run_seed negative cap', lambda: tool.run_seed(img, 1, b'x', -1, 0)),
            ('run_enum ok9', lambda: tool.run_enum(img, 1, b'x', 0, 0, 'ok9')),
            ('run_entry object bytes', lambda: tool.run_entry(img, 1, 0x10, b'x')),
            ('run_entry key too long', lambda: tool.run_entry(
                img, 1, 0x10, (((b'x' * tool.KEY_STRIDE, 0, 0),), 0, 'ok0'))),
            ('run_negatives junk', lambda: tool.run_negatives('x')),
            ('build bytearray', lambda: tool.build(bytearray(b'x'))),
            ('build str', lambda: tool.build('x')),
            ('build wrong capture', lambda: tool.build(self.data)),
        ])

    def test_output_rejects(self):
        result = copy.deepcopy(self.result)
        extra = dict(result, bogus=1)
        short = copy.deepcopy(result)
        short['ident'] = short['ident'][:-1]
        bad_summary = copy.deepcopy(result)
        bad_summary['summary'] = dict(bad_summary['summary'], mismatches=1)
        self.assertRejects([
            ('tsv tab cell', lambda: tool.tsv(('a', 'b'), [('x\ty', 1)])),
            ('tsv short row', lambda: tool.tsv(('a', 'b'), [('x',)])),
            ('tsv bool cell', lambda: tool.tsv(('a',), [(True,)])),
            ('tsv header str', lambda: tool.tsv('ab', [('x', 'y')])),
            ('tsv header dup', lambda: tool.tsv(('a', 'a'), [('x', 'y')])),
            ('render empty', lambda: tool.render({})),
            ('render extra', lambda: tool.render(extra)),
            ('render short rows', lambda: tool.render(short)),
            ('render bad summary', lambda: tool.render(bad_summary)),
            ('main argv str', lambda: tool.main('--out /tmp/x')),
            ('main argv bytes', lambda: tool.main([b'--out', b'/tmp/x'])),
            ('main empty out', lambda: tool.main(['--out', '', '--binary', '/nonexistent-xyz'])),
            ('main missing binary', lambda: tool.main(
                ['--out', '/tmp/x', '--binary', '/nonexistent-xyz'])),
        ])
        self.assertEqual(tool.tsv(('a', 'b'), [('x', 1)]), 'a\tb\nx\t1\n')


if __name__ == '__main__':
    unittest.main()
