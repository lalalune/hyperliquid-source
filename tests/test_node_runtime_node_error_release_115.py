import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-node115-node-error-release'
EXPECTED_MANIFEST_ENTRIES = ('README.md', 'build.sh', 'compiled.json', 'linked.bin', 'probe.rs', 'rebuild.py', 'records.json')
sys.path.insert(0, str(ROOT / 'tools'))
from verify_packets import digest, parse_manifest, resolved  # noqa: E402

SPEC = importlib.util.spec_from_file_location('node_error_release', PACKET / 'rebuild.py')
REBUILD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(REBUILD)


class NodeErrorRelease(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.compiled = json.loads((PACKET / 'compiled.json').read_bytes())
        cls.linked, cls.document = REBUILD.build(cls.compiled)
        cls.elf = REBUILD.Elf((ROOT / REBUILD.TARGET).read_bytes())

    def test_manifest(self):
        manifest = (PACKET / 'MANIFEST.sha256').read_text(encoding="utf-8").splitlines()
        self.assertEqual(
            sorted(line.split(None, 1)[1].strip().lstrip("*") for line in manifest if line.strip()),
            sorted(EXPECTED_MANIFEST_ENTRIES))
        for expected, relative in parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(digest(resolved(ROOT, PACKET, relative)), expected)

    def test_rebuild_reproduces_committed_evidence(self):
        self.assertEqual((PACKET / 'linked.bin').read_bytes(), self.linked)
        self.assertEqual(json.loads((PACKET / 'records.json').read_bytes()), self.document)

    def test_whole_target_scan_has_exactly_these_matches(self):
        self.assertEqual(REBUILD.masked_matches(self.elf, self.compiled['startup']), [0x2cbfc40])
        self.assertEqual(REBUILD.masked_matches(self.elf, self.compiled['node_error']),
                         [0x2aaf620, 0x2df6a20, 0x56309c0, 0x5a4b050])
        self.assertEqual(REBUILD.masked_matches(self.elf, self.compiled['rows_poll']), [0x2aaa360])

    def test_changed_release_table_is_not_found(self):
        cells = next(r['cells'] for r in self.compiled['node_error']['relocations'] if r['role'] == 'jump table')
        # Outer variant 16 (EvmKvsRead) owns a string. Give it variant 15's empty arm.
        changed = cells[:16] + [cells[15]] + cells[17:]
        self.assertNotEqual(changed, cells)
        with self.assertRaisesRegex(ValueError, 'Expected one jump table'):
            self.elf.jump_table(0x2aaf620, changed)

    def test_changed_tag_is_not_matched(self):
        function = copy.deepcopy(self.compiled['node_error'])
        body = bytearray.fromhex(function['body'])
        at = body.index(bytes.fromhex('83f820'))  # cmp eax, 32: nested RpcRequest
        body[at + 2] = 33
        function['body'] = body.hex()
        self.assertEqual(REBUILD.masked_matches(self.elf, function), [])


if __name__ == '__main__':
    unittest.main()
