"""RE-001 #11355: registered copies of matched node 115 functions, rechecked against the captured bytes."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-exact-copy-registration'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]
import search  # noqa: E402

GROUPS = [g for g in ('strict', 'differing') if (PACKET / f'{g}.json').exists()]


class ExactCopyRegistration115(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_against_target(self):
        # check() recomputes referents, equivalence, digests and byte counts, with negative controls.
        for group in GROUPS:
            records, controls = search.check(group)
            self.assertGreater(records, 0)
            self.assertGreaterEqual(controls, records)

    def test_registry_matches_records(self):
        registry = search.load_registry(ROOT)
        # Owners as these records were written; later moves are listed in RE-001-node115-function-owners.
        sys.path.append(str(ROOT / 'research/work-items/RE-001-node115-function-owners'))
        from moved import restore
        node = restore([w for w in registry['windows'] if w['target'] == 'node115'])
        # A packet that identifies a copied function supersedes its entry and keeps it as prior_candidate.
        entries = [c for w in node for c in (w, w.get('prior_candidate') or {}) if 'id' in c]
        by_id = {w['id']: w for w in entries if w['id'].startswith(tuple(search.PREFIX.values()))}
        for group in GROUPS:
            path = PACKET / f'{group}.json'
            rel = path.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][rel], hashlib.sha256(path.read_bytes()).hexdigest())
            records = json.loads(path.read_text())['records']
            mine = [i for i in by_id if i.startswith(search.PREFIX[group])]
            self.assertEqual(len(mine), len(records))
            for i, r in enumerate(records):
                w = by_id[f"{search.PREFIX[group]}{r['start']:x}"]
                for key in ('start', 'end', 'component', 'target_body_sha256', 'source'):
                    self.assertEqual(w[key], r[key], w['id'])
                self.assertEqual(w.get('dependency'), r.get('dependency'))
                self.assertEqual(w['relocations'], {'path': rel, 'pointer': ['records', i, 'relocations']})
                self.assertEqual(w['label'], search.label(r, group))
        spans = sorted((w['start'], w['end'], w['id']) for w in node)
        for a, b in zip(spans, spans[1:]):
            if any(x[2].startswith(tuple(search.PREFIX.values())) for x in (a, b)):
                self.assertLessEqual(a[1], b[0], (a[2], b[2]))


if __name__ == '__main__':
    unittest.main()
