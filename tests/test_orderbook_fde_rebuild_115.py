"""RE-006 order-book FDE rebuild: node #115 complete-FDE byte matches of reconstructed book code."""
import importlib.util
import json
import shutil
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-orderbook-fde-rebuild'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
PREFIX = 'node115-re006-obfde-'


def load_census():
    spec = importlib.util.spec_from_file_location('re006_obfde_census', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def have_toolchain(expected):
    if shutil.which('rustc') is None:
        return False
    r = subprocess.run(['rustc', '+1.95.0', '--version'], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == expected


class OrderbookFdeRebuild(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / 'windows.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_verifier_passes(self):
        n, total, raw = self.census.verify(quiet=True)
        self.assertEqual(n, self.doc['summary']['windows'])
        self.assertEqual(total, self.doc['summary']['bytes'])
        self.assertEqual(raw, self.doc['summary']['raw_equal_bytes'])
        self.assertGreaterEqual(n, 1)

    def test_rebuild_reproduces_every_body(self):
        if not have_toolchain(self.census.TOOLCHAIN):
            self.skipTest('pinned rustc 1.95.0 toolchain not installed')
        n, _, _ = self.census.verify(do_rebuild=True, quiet=True)
        self.assertEqual(n, len(self.doc['windows']))

    def test_digest_prefix_and_attribution(self):
        self.assertEqual(self.doc['target']['sha256'], DIGEST)
        self.assertEqual(self.census.TARGET_SHA256, DIGEST)
        for w in self.doc['windows']:
            self.assertTrue(w['id'].startswith(PREFIX))
            self.assertEqual((w['target'], w['component']), ('node115', 'orderbook'))
            if 'dependency' in w:
                self.assertIn(w['dependency'], ('rust-core', 'rust-alloc', 'rust-std'))
                self.assertEqual(w['source_kind'], 'sysroot-crate rebuild')
            else:
                self.assertEqual(w['source_kind'], 'first-party rebuild')

    def test_registry_agrees_with_packet(self):
        reg = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = list(reg['windows'])
        for shard in reg.get('shards', []):
            rows += json.loads((ROOT / shard).read_text())['windows']
        # Compare under the owners the packet was built with; RE-001-node115-function-owners moved one window to risk.
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore
        mine = {w['id']: w for w in restore(rows) if w['id'].startswith(PREFIX)}
        if not mine:
            self.skipTest('packet windows not registered in this checkout')
        # A later placement keeps this packet's unlinked candidate intact.
        for key, row in mine.items():
            if 'prior_candidate' not in row:
                continue
            original = row['prior_candidate']
            for field in ('id', 'component', 'target', 'start', 'end', 'target_body_sha256', 'label', 'source_kind'):
                self.assertEqual(row[field], original[field], key)
            self.assertIsNone(row['relocations'])
            src = row['source']
            self.assertEqual(src['encoding'], 'binary')
            offset = src['offset']
            self.assertGreaterEqual(offset, 0)
            placed = (ROOT / src['path']).read_bytes()[offset:offset + row['end'] - row['start']]
            self.assertEqual(self.census.sha(placed), row['target_body_sha256'], key)
            self.assertEqual(src['body_sha256'], row['target_body_sha256'], key)
            mine[key] = original
        self.assertEqual(mine, {w['id']: w for w in self.doc['windows']})

    def test_corrupted_body_fails(self):
        w = self.doc['windows'][0]
        rels = self.doc['relocations'][0]
        masked = {k for r in rels for k in range(r['offset'], r['offset'] + 4)}
        off = next(k for k in range(w['end'] - w['start']) if k not in masked)
        bad = bytearray(self.bodies)
        bad[w['source']['offset'] + off] ^= 0xff
        doc = json.loads(json.dumps(self.doc))
        doc['summary']['bodies_bin_sha256'] = self.census.sha(bytes(bad))
        for x in doc['windows']:
            if x['source']['offset'] == w['source']['offset']:
                x['source']['body_sha256'] = self.census.sha(
                    bytes(bad[x['source']['offset']:x['source']['offset'] + x['end'] - x['start']]))
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=bytes(bad), quiet=True)

    def test_shifted_window_fails(self):
        doc = json.loads(json.dumps(self.doc))
        doc['windows'][0]['start'] += 1
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_unmasked_relocation_fails(self):
        data, text, _ = self.census.load_target()
        doc = json.loads(json.dumps(self.doc))
        for i, w in enumerate(doc['windows']):
            body = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
            tgt = self.census.tbytes(data, text, w['start'], w['end'])
            j = next((k for k, r in enumerate(doc['relocations'][i])
                      if body[r['offset']:r['offset'] + 4] != tgt[r['offset']:r['offset'] + 4]), None)
            if j is not None:
                del doc['relocations'][i][j]
                break
        else:
            self.skipTest('no relocation field differs from the target')
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_wrong_target_symbol_fails(self):
        doc = json.loads(json.dumps(self.doc))
        if len(doc['records']) < 2:
            self.skipTest('needs two windows')
        a, b = doc['records'][0], doc['records'][-1]
        a['compiled_symbol'], b['compiled_symbol'] = b['compiled_symbol'], a['compiled_symbol']
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)


    def twin_case(self):
        starts = [w['start'] for w in self.doc['windows']]
        if 0x22eea60 not in starts:
            self.skipTest('no 0x22eea60 window')
        i = starts.index(0x22eea60)
        w = self.doc['windows'][i]
        body = self.bodies[w['source']['offset']:w['source']['offset'] + w['end'] - w['start']]
        return body, self.doc['relocations'][i]

    def test_twin_check_controls(self):
        body, rels = self.twin_case()
        data, text, _ = self.census.load_target()
        self.assertIsNone(self.census.twin_check(data, text, 0x22eef90, 0x22eea60, body, rels))
        why = self.census.twin_check(data, text, 0x50bcc80, 0x22eea60, body, rels)
        self.assertIn('not relocation-qualified', why)
        bad = bytearray(data)
        o = text['offset'] + 0x22eef90 - text['address'] + rels[0]['offset']
        bad[o:o + 4] = (int.from_bytes(bad[o:o + 4], 'little', signed=True) + 16).to_bytes(4, 'little', signed=True)
        why = self.census.twin_check(bytes(bad), text, 0x22eef90, 0x22eea60, body, rels)
        self.assertIn('decodes to', why)

    def test_unregistered_twin_fails(self):
        doc = json.loads(json.dumps(self.doc))
        recs = [r for r in doc['records'] if 'twin_of' in r]
        if not recs:
            self.skipTest('no twin window')
        del recs[0]['twin_of']
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc, bodies=self.bodies, quiet=True)

    def test_merged_accounting_controls(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = list(reg["windows"])
        for shard in reg.get("shards", []):
            rows += json.loads((ROOT / shard).read_text())["windows"]
        sweep = [w for w in rows if w.get("id") == "node115-re006-obfde-3d987f0"]
        self.assertEqual(len(sweep), 1)
        self.assertEqual(
            (sweep[0]["component"], sweep[0]["end"] - sweep[0]["start"]),
            ("risk", 834),
        )
        # This packet's 315-byte candidate for 0x2360700 stays a near miss. Only the complete
        # match of RE-006-node115-spot-book-refs may cover that function.
        book_refs = ("node115-re006-spot-book-refs-2360700", 0x2360700, 0x2360833)
        self.assertEqual([book_refs], [
            (w["id"], w["start"], w["end"]) for w in rows
            if w.get("target") == "node115" and w["start"] <= 0x2360700 < w["end"]
        ])

        coverage = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_text())
        covered_sweep = [
            w for w in coverage["windows"]
            if w.get("id") == "node115-re006-obfde-3d987f0"
        ]
        self.assertEqual(len(covered_sweep), 1)
        self.assertEqual(covered_sweep[0]["component"], "risk")
        vecdeque = [
            w for w in coverage["windows"]
            if w.get("id") == "node115-consensus-low-ring-lower-bound-24c4810"
        ]
        self.assertEqual(len(vecdeque), 1)
        self.assertEqual(
            (
                vecdeque[0]["component"],
                vecdeque[0].get("dependency"),
                vecdeque[0]["end"] - vecdeque[0]["start"],
            ),
            ("consensus", "rust-alloc", 250),
        )
        self.assertTrue(all(
            (w["id"], w["start"], w["end"]) == book_refs
            for w in coverage["windows"] if w["start"] <= 0x2360700 < w["end"]
        ))

        packet = "research/work-items/RE-006-node115-orderbook-fde-rebuild"
        for name in ("README.md", "windows.json", "bodies.bin"):
            rel = f"{packet}/{name}"
            self.assertEqual(
                reg["evidence_sha256"][rel],
                self.census.sha((ROOT / rel).read_bytes()),
            )
        log = (ROOT / packet / "offline.log").read_text()
        self.assertIn(
            "variant=manual_exact_capacity: built 307 B, 39 changed lines", log
        )
        self.assertIn("dec r8", log)
        self.assertIn("cmp rax, r13", log)

if __name__ == '__main__':
    unittest.main()
