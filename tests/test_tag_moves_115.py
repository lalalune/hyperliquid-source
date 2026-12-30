"""Rule 1 of issue #11362 for types that a source file proves (RE-001-node115-function-owners/tag_moves.py)."""
import csv
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'
sys.path[:0] = [str(PACKET), str(ROOT / 'tools')]


@unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'target absent')
class TagMoves115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('tag_moves_115', PACKET / 'tag_moves.py')
        cls.m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.m)
        cls.t, cls.types = cls.m.Target(), cls.m.owners()
        cls.rows = list(csv.DictReader((PACKET / 'tag-moves.tsv').read_text().splitlines(), delimiter='\t'))

    def test_rows_against_target_and_registry(self):
        self.assertEqual((len(self.rows), sum(int(r['end_va'], 16) - int(r['start_va'], 16) for r in self.rows)), (232, 848481))
        self.m.check(self.t, self.types, self.rows)

    def test_restore_gives_the_old_owner_and_tag(self):
        from byte_progress import load_registry
        from moved import restore
        old = {w['id']: w for w in restore(load_registry(ROOT)['windows']) if w['target'] == 'node115'}
        for r in self.rows:
            w = old.get(r['window_id'])
            if w:  # else a later packet replaced it
                self.assertEqual((w['component'], w.get('dependency')), (r['old_component'], r['old_dependency']), w['id'])

    def test_controls(self):
        claim, paths = self.m.claim, self.t.paths
        texts = self.t.texts(int(self.rows[0]['start_va'], 16))
        self.assertIsNotNone(claim(texts, self.types, paths))
        text = 'struct variant VoteGlobalAction::SetHardPolicy with 3 elements'
        self.assertEqual(claim([text], self.types, paths)[2], 'l1/src/action/vote_global.rs')
        self.assertIsNone(claim([text], self.types, paths - {'l1/src/action/vote_global.rs'}))   # no Location names the file
        self.assertIsNone(claim([text, 'struct WithdrawAction3 with 5 elements'], self.types, paths))  # two types
        self.assertIsNone(claim([text.replace('Global', 'Local')], self.types, paths))           # a type without a file
        self.assertIsNone(claim([], self.types, paths))
        # The type text of a library type gives no first-party owner: "struct Withdrawal with 4 elements" (alloy-eips).
        self.assertIsNone(claim(['struct Withdrawal with 4 elements'], self.types, paths))
        # Nor does a table row whose basis is weaker than a source file.
        with (PACKET / 'type-owners.tsv').open() as fh:
            weak = next(r['type'] for r in csv.DictReader(fh, delimiter='\t') if r['basis'] == 'split')
        self.assertIsNone(claim([f'struct {weak} with 2 elements'], self.types, paths))

    def test_generic_body_without_a_type_is_not_selected(self):
        # 0x292d570 is an `expecting` body: it names an enum but holds no length error text.
        self.assertEqual(self.t.texts(0x292d570), [])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-function-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'abci-lead-moves.log', 'abci_moves.py', 'agreed-vaults-moves.tsv', 'agreed_vaults_moves.py', 'blind-promoted.tsv', 'blind.py', 'blind.tsv', 'bridge-lead-moves.log', 'bridge_moves.py', 'decode.py', 'dex-registry-inventory.tsv', 'double-claims.tsv', 'exchange-lead-moves.log', 'exchange_moves.py', 'features.py', 'gaps.tsv', 'info-api-lead-moves.log', 'info_api_moves.py', 'l1-shared-lead-moves.log', 'l1_shared_moves.py', 'label-review.tsv', 'label_review.py', 'labels.py', 'largest.tsv', 'move-review-2.tsv', 'move-review.tsv', 'moved-windows.tsv', 'moved.py', 'node-runtime-lead-moves.log', 'node_runtime_moves.py', 'offline.log', 'orderbook-lead-moves.log', 'orderbook_moves.py', 'owners-patch.tsv', 'owners.py', 'owners.tsv.gz', 'payload-evidence.tsv', 'per-owner.tsv', 'proposed-moves.tsv', 'risk-lead-moves.log', 'risk_moves.py', 'slice1-dep-conflicts.tsv', 'slice1-drop-glue.tsv', 'slice1-lower-double-claims.tsv', 'slice1-lower-owners.log', 'slice1-lower-registered-unknowns.tsv', 'slice1-lower-summary.json', 'slice1-lower-unregistered-unknowns.tsv', 'slice1-other-component.tsv', 'slice1-settlements.log', 'slice1-type-settlements.tsv', 'slice1_lower_owners.py', 'slice1_settlements.py', 'storage-lead-moves.log', 'storage_moves.py', 'summary.json', 'suspects.py', 'suspects.tsv', 'tag-moves.tsv', 'tag_moves.py', 'tracker-serializers.tsv', 'transport-lead-moves.log', 'type-owners.tsv', 'type-rulings.tsv', 'type_table.py'])
        digests = dict(reversed(line.split(maxsplit=1)) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        for name in ('tag_moves.py', 'tag-moves.tsv', 'moved-windows.tsv'):
            self.assertEqual(digests[name], hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), name)


if __name__ == '__main__':
    unittest.main()
