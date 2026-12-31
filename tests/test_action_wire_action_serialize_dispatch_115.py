#!/usr/bin/env python3
"""RE-005 / #3912: node #115 Action::serialize dispatcher packet (0x36b1600, 0x36ab7f0, 0x471c040, 0x41b1ac0)."""
import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-node115-action-serialize-dispatch'
TARGET_SHA256 = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


class ActionSerializeDispatch115Tests(unittest.TestCase):
    def test_manifest_covers_every_packet_file(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-action-serialize-dispatch/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'action_serialize.rs', 'arms.tsv', 'build.sh', 'cgu_sweep.sh', 'cgu_sweep.tsv', 'crosscheck.log', 'crosscheck.py', 'crosscheck.tsv', 'entry_context.rs', 'gen_source.py', 'offline.log', 'rebuilt.bin', 'records.json', 'vectors.tsv', 'verify.py', 'windows.json'])
        rows = [line.split('  ', 1) for line in
                (PACKET / 'MANIFEST.sha256').read_text(encoding='utf-8').splitlines() if line.strip()]
        self.assertEqual({rel for _, rel in rows},
                         {p.name for p in PACKET.iterdir() if p.name != 'MANIFEST.sha256'})
        for want, rel in rows:
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)
        self.assertIn('#![forbid(unsafe_code)]', (PACKET / 'action_serialize.rs').read_text(encoding='utf-8'))
        self.assertNotIn('unsafe', (PACKET / 'entry_context.rs').read_text(encoding='utf-8'))

    def test_records_bind_the_four_fdes(self):
        doc = json.loads((PACKET / 'records.json').read_text(encoding='utf-8'))
        self.assertEqual(doc['target_sha256'], TARGET_SHA256)
        self.assertEqual([(r['start_va'], r['end_va'], r.get('dependency'), r.get('build')) for r in doc['records']],
                         [('0x36b1600', '0x36b3f7d', None, None), ('0x36ab7f0', '0x36ab90c', None, None),
                          ('0x471c040', '0x471c15b', 'vendored-crates', None),
                          ('0x41b1ac0', '0x41b1b9b', 'vendored-crates', 'entry-context')])
        self.assertIn('-Ccodegen-units=5', doc['entry_context']['flags'])
        self.assertEqual(doc['summary']['bindings'],
                         {'jump-table': 1, 'rodata': 372, 'call': 103, 'got': 3, 'plt': 1, 'panic-location': 1})
        # The 16-CGU rendering of 0x41b1ac0 (222 B) stays recorded as a negative result.
        self.assertEqual([(u['start_va'], u['compiled_bytes']) for u in doc['unmatched']],
                         [('0x46d72c0', 198), ('0x41b1ac0', 222)])
        # The 198 B ReassessFees stand-in equals the index-64 serializers of two other Action copies.
        self.assertEqual([(x['start_va'], [c['fde_start'] for c in x['caller_sites']])
                          for x in doc['unmatched'][0]['same_shape_fdes']],
                         [('0x2917f90', ['0x2bce570']), ('0x53cd190', ['0x4d84400'])])
        # Review fix: the 5-CGU entry-context build reproduces 0x41b1ac0 but not its caller or callees.
        ctx = {p['start_va']: ([c['bytes'] for c in p['compiled']], p['matched'])
               for p in doc['build_profiles']['entry-context']}
        self.assertEqual(ctx['0x41b1ac0'], ([219], True))
        self.assertEqual(ctx['0x471c040'], ([241], False))
        self.assertEqual(ctx['0x36ab7f0'], ([575], False))
        self.assertEqual(ctx['0x41c6110'], ([536, 1271], False))
        self.assertEqual(ctx['0x41c6610'], ([536, 1271], False))
        main = {p['start_va']: p['matched'] for p in doc['build_profiles']['main']}
        self.assertEqual(sorted(k for k, m in main.items() if not m), ['0x41b1ac0', '0x46d72c0'])
        # Review fix: every rebuilt codegen unit is in mangled-name order.
        self.assertEqual(doc['cgu_name_order'],
                         {'main': {'objects': 16, 'adjacent_pairs': 132, 'descending_pairs': 0},
                          'entry-context': {'objects': 5, 'adjacent_pairs': 143, 'descending_pairs': 0}})
        windows = json.loads((PACKET / 'windows.json').read_text(encoding='utf-8'))
        self.assertEqual([w['start'] for w in windows['windows']], [0x36B1600, 0x471C040, 0x41B1AC0])
        self.assertEqual([w['start'] for w in windows['already_registered']], [0x36AB7F0])

    def test_verifier_rederives_the_packet_from_node115(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        proc = subprocess.run([sys.executable, str(PACKET / 'verify.py')], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn('PASS: 4/4 FDEs relocation-qualified (11407 B, 9483/9483 non-relocation B, '
                      '481 relocations bound', out)
        self.assertIn("92 arms {'unit-struct': 3, 'call': 86, 'niche': 1, 'string-field': 1, "
                      "'zst-call': 1}; 92 callee bindings", out)
        self.assertIn('1260 non-relocation byte flips, 481 +8 relocation shifts, 4 extent truncations, '
                      '372 literal mutations, 1 Location mutation, 91 jump-table swaps', out)
        self.assertIn('0x36ab7f0 already registered as node115-fp-i3912-tagged-arm-validator-l1-stream-36ab7f0', out)
        self.assertNotIn('0x36b1600 already registered', out)
        self.assertIn('registry: 3 original windows retained in the registry (11123 B), evidence pinned; 0x46d72c0 '
                      'registered as node115-fp-i3912-tagged-arm-reassess-fees-46d72c0 (same extent and digest; its '
                      "201 B rebuild has this packet's 198 B instructions and call offsets plus one duplicated "
                      'mov [rbx], rbp tag store)', out)
        self.assertIn('unmatched 0x46d72c0 (201 B): the 198 B rebuild equals 2 other FDE(s)', out)
        self.assertIn('one flipped byte matches none', out)
        self.assertIn('encoding 81a474797065a46e6f6f70 match', out)
        self.assertIn('48 corrupted preimages rejected', out)
        self.assertIn('entry-context build reproduces 3/10 profiled functions', out)
        self.assertIn('serialize_entry 0x41b1ac0 is reproduced only at [5] codegen units; no build at 1-16 or 32 '
                      'units reproduces it together with its caller 0x471c040', out)
        self.assertIn('6 mutated profiles and sweep rows claiming one rejected', out)
        # Review fix: node #115 puts a name-order break between 0x41b1ac0 and the write_str pair.
        self.assertIn('node #115 name order: 0x41c5410..0x41c5489 is serde Visitor::visit_u8 (calls 0x3046740); '
                      'among 7 named windows from 0x41b1ac0 to 0x41c6610 the only descending step is '
                      '0x41c3b90 -> 0x41c5410, so a codegen-unit boundary lies among the 11 gaps around the '
                      '10 FDEs 0x41c3de0..0x41c540a', out)
        self.assertFalse((PACKET / '__pycache__').exists())

    def test_arm_table_agrees_with_every_action_tag_table_on_main(self):
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
        proc = subprocess.run([sys.executable, str(PACKET / 'crosscheck.py')], cwd=ROOT, env=env,
                              capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        out = proc.stdout
        self.assertIn('index rule (13 dispatchers): 13 agree, 0 contradict', out)
        self.assertIn('11 serializer copies (RE-010 tool): 92 agree, 0 contradict', out)
        self.assertIn('RE-010 tool decode of 0x36b1600: 227 agree, 0 contradict', out)
        self.assertIn('serde VARIANTS slices (ELF): 94 agree, 0 contradict', out)
        self.assertIn('PASS: no contradictions; negative controls rejected: 91 adjacent name swaps, '
                      '10 arm-kind changes, 13 default-index changes', out)


if __name__ == '__main__':
    unittest.main()
