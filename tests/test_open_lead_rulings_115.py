"""RE-001-node115-open-lead-rulings: the table keeps its own rules, and altered facts are refused."""
import copy
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-open-lead-rulings'
TARGET = ROOT / 'artifacts/node/115/hl-node'


def load_verify():
    path, facts = list(sys.path), sys.modules.pop('facts', None)
    spec = importlib.util.spec_from_file_location('open_lead_rulings_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = path
        sys.modules.pop('facts', None)
        if facts:
            sys.modules['facts'] = facts
    return module


VERIFY = load_verify()


def changed(rows, address, **values):
    out = copy.deepcopy(rows)
    next(r for r in out if r['address'] == address).update(values)
    return out


class Table(unittest.TestCase):
    def setUp(self):
        self.rows = VERIFY.table('rulings.tsv')

    def test_manifest(self):
        listed = {}
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split()
            listed[name] = digest
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'}
        self.assertEqual(set(listed), files)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-open-lead-rulings/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'facts.py', 'offline.log', 'rulings.tsv', 'skeptic-assets.md', 'skeptic-foundation.md', 'twins.tsv', 'verify.py'])
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_scope_and_rules(self):
        self.assertEqual([sum(r['table'] == t for r in self.rows) for t in ('assets', 'foundation')], [237, 96])
        self.assertEqual(VERIFY.rules(self.rows), [])

    def test_rules_refuse_overstated_rows(self):
        for address, values in (
                ('0x2343d20', {'owner': 'sysroot:alloc'}),           # a first-party Location is inlined
                ('0x2a89500', {'owner': 'exchange'}),                # weak evidence does not move an owner
                ('0x36740c0', {'owner': 'foundation'}),              # refuted, no owner
                ('0x2bec9d0', {'strength': 'proof'})):               # symbol order is not proof
            self.assertNotEqual(VERIFY.rules(changed(self.rows, address, **values)), [], address)


@unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'target binary is not present')
class Target(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = VERIFY.Facts()
        cls.rows, cls.twins = VERIFY.table('rulings.tsv'), VERIFY.table('twins.tsv')

    def test_cited_facts(self):
        self.assertEqual(VERIFY.check(self.facts, self.rows, self.twins), [])

    def test_altered_facts_are_refused(self):
        for address, values in (
                ('0x2bfd360', {'argument': 'l1::clearinghouse'}),    # wrong module
                ('0x2bba100', {'argument': '0x5490660'}),            # not a copy
                ('0x547e630', {'argument': 'utils::abi_encode_x'}),  # string is not there
                ('0x2a40320', {'argument': 'node'}),                 # wrong user of the lock scope
                ('0x5b7ca10', {'argument': '0x5a32be0'}),            # not a callee
                ('0x3c47b60', {'callers': '0x2484830'}),             # callers left out
                ('0x14cd400', {'locations': 'base/chain_ext.rs:40'}),
                ('0x38b7320', {'size': '2376'})):
            bad = VERIFY.check(self.facts, changed(self.rows, address, **values), self.twins)
            self.assertTrue(bad and all(address in b for b in bad), (address, bad))


if __name__ == '__main__':
    unittest.main()
