"""MIT. RE-006-node115-cloid-tracker-restore: client-ID tracker states of
node #115 that the order rows alone do not determine.

Reruns the packet's three sequences through tools/x86_115.py and requires
the committed probe.log, whose states src/hl-node/src/ledgers.rs
(repeated_client_ids_and_their_tracker_survive_a_round_trip) restores."""
import hashlib
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-cloid-tracker-restore"
BINARY = ROOT / "artifacts/node/115/hl-node"
CID = "07070707070707070707070707070701"


def block(log, name, op):
    """Lines printed after operation `op` of sequence `name`."""
    lines = log.splitlines()
    at = lines.index("scenario " + name + " AB 100000000 0")
    ops = [i for i in range(at + 1, len(lines)) if lines[i].startswith("> ")]
    start = ops[op]
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith(("> ", "scenario"))), len(lines))
    return lines[start + 1:end]


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class TrackerLog(unittest.TestCase):
    def setUp(self):
        self.log = (PKT / "probe.log").read_text()

    def test_manifest(self):
        external = {'../../../src/hl-node/src/ledgers.rs', '../../../src/node115-orderbook/src/matching.rs', '../../../tests/test_cloid_tracker_restore_115.py'}
        entries = manifest_entries((PKT / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PKT).as_posix() for p in PKT.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PKT / name).resolve().read_bytes()).hexdigest(), digest, name)

    def test_states(self):
        self.assertTrue(self.log.startswith("target a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301\n"))
        clients = lambda name, op: [l for l in block(self.log, name, op) if l.startswith("client ")]
        # Two bids with one client ID: the tracker names the newer, 101.
        self.assertEqual(clients("newest_cancelled", 1), [f"client A {CID} 101"])
        # Cancelling or filling 101 leaves 100 resting with no entry.
        for name, op in (("newest_cancelled", 2), ("newest_filled", 2)):
            rest = block(self.log, name, op)
            self.assertTrue(any(l.startswith("level 0 49000 500 1 100,A,") for l in rest), name)
            self.assertEqual(clients(name, op), [], name)
        # The older order at the better price: cancelling the newer one, 101,
        # also leaves 100 without an entry.
        self.assertEqual(clients("older_at_better_price", 1), [f"client A {CID} 101"])
        self.assertEqual(clients("older_at_better_price", 2), [])


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node #115 binary absent")
class TrackerReplay(unittest.TestCase):
    def test_replay_matches_log(self):
        sys.path.insert(0, str(PKT))
        import probe

        got = "\n".join(probe.lines()) + "\n"
        self.assertEqual(got, (PKT / "probe.log").read_text())
        # Control (sweep.log): with the order-ID test at 0x434dcd8 (in the tracker removal
        # 0x434dca0) inverted, cancelling 101 keeps its entry.
        import verify

        image = probe.r.x.load_image()
        _, lines, _ = verify.run(image, probe.CASES[0], verify.inverted(image, 0x434DCD8), upto=2)
        after = lines[max(i for i, l in enumerate(lines) if l.startswith("> ")):]
        self.assertIn(f"client A {CID} 101", after)


if __name__ == "__main__":
    unittest.main()
