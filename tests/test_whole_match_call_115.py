"""MIT. RE-006-node115-whole-match-call: replay checks and controls.

Replays a few committed sequences through the node #115 machine code with
tools/x86_115.py and compares every line with the vectors that the Rust test
src/exchange/tests/whole_call_115.rs consumes."""
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-whole-match-call"
VECTORS = ROOT / "src/exchange/tests/data/whole_call_115.tsv"
BINARY = ROOT / "artifacts/node/115/hl-node"
sys.path.insert(0, str(PKT))


def load(name):
    spec = importlib.util.spec_from_file_location(f"whole115_{name}", PKT / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def sections():
    """Committed lines per scenario, header included."""
    out = {}
    for line in VECTORS.read_text().splitlines():
        if line.startswith("scenario "):
            name = line.split()[1]
            out[name] = []
        out[name].append(line)
    return out


class WholeMatchCall(unittest.TestCase):
    def test_manifest(self):
        rows = (PKT / "MANIFEST.sha256").read_text().split("\n")
        rows = [r.split(None, 1) for r in rows if r.strip()]
        self.assertEqual({rel for _, rel in rows}, {'README.md', 'replay.py', 'scenarios.py', 'verify.py', 'records.json', 'replay.log', '../../../src/exchange/tests/data/whole_call_115.tsv', '../../../src/exchange/tests/whole_call_115.rs', '../../../tests/test_whole_match_call_115.py'})
        for digest, rel in rows:
            path = (PKT / rel).resolve()
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
        self.assertIn("../../../src/exchange/tests/data/whole_call_115.tsv", [r for _, r in rows])

    def test_vectors_cover_every_scenario(self):
        scenarios = load("scenarios")
        names = [c[0] for c in scenarios.all_scenarios()]
        self.assertEqual(list(sections()), names)
        text = VECTORS.read_text()
        for line in ("reply error 8", "status ", "fill ", "reduce ", "client ", "reply cancel 0"):
            self.assertIn("\n" + line, text)


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class TargetReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load("verify")
        cls.image = cls.verify.x.load_image()
        cls.cases = {c[0]: c for c in load("scenarios").all_scenarios()}
        cls.committed = sections()

    def replay(self, name, patches=None):
        return self.verify.run(self.image, self.cases[name], patches)[1]

    def test_sequences_match_committed_lines(self):
        for name in ("time_priority_0", "self_trade_ioc", "reduce_only_cancel", "duplicate_client_id_cancel"):
            self.assertEqual(self.replay(name), self.committed[name], name)

    def test_inverted_self_trade_test_changes_lines(self):
        patch = self.verify.inverted(self.image, 0x5911ea4)
        self.assertEqual(patch, {0x5911ea4: self.image.blob[self.image.offset(0x5911ea4)] ^ 1})
        self.assertNotEqual(self.replay("self_trade", patch), self.committed["self_trade"])

    def test_edited_line_is_noticed(self):
        lines = list(self.committed["time_priority_0"])
        at = next(i for i, l in enumerate(lines) if l.startswith("fill "))
        fields = lines[at].split()
        fields[10] = str(int(fields[10]) + 1)  # lots
        lines[at] = " ".join(fields)
        self.assertNotEqual(lines, self.committed["time_priority_0"])
        self.assertNotEqual(self.replay("time_priority_0"), lines)


if __name__ == "__main__":
    unittest.main()
