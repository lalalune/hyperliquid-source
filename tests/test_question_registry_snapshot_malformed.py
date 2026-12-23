"""A malformed ownership snapshot reads as unknown, never as a crash."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    'question_registry', ROOT / 'tools/question_registry.py')
REGISTRY = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REGISTRY)


class MalformedSnapshotTests(unittest.TestCase):
    def snapshot_root(self, fetched_at):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        root = Path(temp.name)
        path = root / 'research/questions/ownership-snapshot.json'
        path.parent.mkdir(parents=True)
        # Every field refresh_ownership writes, so that only the timestamp
        # under test can make the snapshot read as unknown.
        path.write_text(json.dumps(
            {'schema_version': 1, 'source': 'GitHub REST API via gh',
             'fetched_at': fetched_at, 'issues': {}, 'pull_requests': {}}))
        return root

    def test_non_string_and_naive_fetched_at_are_unknown(self):
        for fetched_at in (123, '2026-12-06T00:00:00'):
            root = self.snapshot_root(fetched_at)
            self.assertIsNone(REGISTRY.read_ownership_snapshot(root))
            data, state = REGISTRY.snapshot_state(root)
            self.assertIsNone(data)
            self.assertIn('unknown', state)

    def test_aware_fetched_at_is_accepted(self):
        now = datetime.now(timezone.utc).replace(microsecond=0)
        root = self.snapshot_root(now.isoformat().replace('+00:00', 'Z'))
        self.assertIsNotNone(REGISTRY.read_ownership_snapshot(root))


if __name__ == '__main__':
    unittest.main()
