"""RE-009 #3923. Static checks on the single #115 owned-buffer spot writer."""
import copy
import hashlib
import importlib.util
from pathlib import Path
import unittest
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-009-i3923-abci-spot-user-writer"
SPEC = importlib.util.spec_from_file_location("abci_spot_writer_evidence", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class SpotUserWriter115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = proof.uw.load_target()
        cls.source = proof.stored()
        cls.raw = cls.node.body(proof.START, proof.SIZE)
        cls.rows = cls.source[-1]["relocations"]

    @classmethod
    def tearDownClass(cls):
        del cls.node

    def test_static_replay_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-i3923-abci-spot-user-writer/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml.in', 'README.md', 'baseline.bin', 'build.sh', 'helpers.bin', 'offline.log', 'previous.json', 'records.json', 'src/main.rs', 'src/tests.rs', 'successor.log', 'unwind.bin', 'verify.py', 'writer.bin'])
        for path, data in proof.artifacts(self.node, self.source).items():
            if str(path) == str(proof.CODE):
                live_doc = proof.json.loads((proof.ROOT / path).read_bytes())
                want_doc = proof.json.loads(data)
                self.assertEqual(len(live_doc["windows"]), len(want_doc["windows"]))
                for lw, ww in zip(live_doc["windows"], want_doc["windows"]):
                    cur = lw
                    while cur != ww and "prior_candidate" in cur:
                        cur = cur["prior_candidate"]
                    self.assertEqual(cur, ww)
                    self.assertEqual((lw["start"], lw["end"], lw["target_body_sha256"]),
                                     (ww["start"], ww["end"], ww["target_body_sha256"]))
            else:
                self.assertEqual(data, (proof.ROOT / path).read_bytes(), str(path))
        listed = {name: value for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()
                  for value, name in [line.split("  ", 1)]}
        expected = {str(p.relative_to(PACKET)): hashlib.sha256(p.read_bytes()).hexdigest()
                    for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts
                    and p.name != "MANIFEST.sha256"}
        self.assertEqual(listed, expected)
        self.assertNotIn("registry+", (PACKET / "Cargo.lock").read_text())

    def test_previous_writer_is_retained_once(self):
        current = proof.json.loads((proof.ROOT / proof.CODE).read_bytes())["windows"]
        self.assertEqual(len(current), 1)
        prior = proof.json.loads((PACKET / "previous.json").read_bytes())
        cur = current[0]
        while cur.get("prior_candidate") != prior and "prior_candidate" in cur:
            cur = cur["prior_candidate"]
        self.assertEqual(cur.get("prior_candidate"), prior)
        self.assertEqual(current[0]["id"], prior["id"])
        path = proof.ROOT / "research/byte-windows/vendored-crates-p16-spot-user-state-vec.json"
        for row in proof.json.loads(path.read_bytes())["windows"]:
            self.assertNotEqual(row["id"], prior["id"])
            self.assertTrue(row["end"] <= proof.START or row["start"] >= proof.END)

    def test_same_extent_baseline_fails_at_d_load(self):
        body, baseline = self.source[:2]
        self.assertEqual(baseline[0x294:0x298], bytes.fromhex("498b4720"))
        self.assertEqual(body[0x294:0x298], bytes.fromhex("498b0424"))
        self.assertEqual([i for i, (a, b) in enumerate(zip(body, baseline, strict=True)) if a != b],
                         [0x296, 0x297])
        self.assertEqual(sum(x == y for x, y in zip(body, self.raw, strict=True)), 1258)
        with self.assertRaisesRegex(ValueError, "writer differs"):
            proof.artifacts(self.node, (baseline, *self.source[1:]))

    def test_writer_caller_and_date_route(self):
        routes = proof.routes(self.node)
        by_site = {r["site"]: r["target"] for r in routes["edges"]}
        self.assertEqual(by_site[0x417A6F4], 0x3BFF1D0)
        self.assertEqual(by_site[0x41D0096], 0x41B0BE0)
        self.assertEqual(proof.dynamic(self.node)["slots"]["0x64e1158"], 0x1628BC0)
        original = self.node.body
        for address in [0x417A6F4, 0x41B0C36, 0x3BFF459, 0x4534606]:
            def corrupt(site, size):
                data = original(site, size)
                return data if site != address else data[:-1] + bytes([data[-1] ^ 1])
            with self.subTest(address=address), patch.object(self.node, "body", corrupt):
                with self.assertRaises(ValueError):
                    proof.routes(self.node)

    def test_all_call_displacements_and_fixed_bytes(self):
        self.assertEqual(proof.controls(self.node, self.source), (1240, 96, 177))
        self.assertEqual([r["kind"] for r in self.rows].count(4), 20)
        self.assertEqual([r["kind"] for r in self.rows].count(9), 4)

    def test_duplicate_collector_and_wrong_relocation(self):
        for index, field, value in [(7, "symbol", self.rows[5]["symbol"]), (0, "addend", -3),
                                    (16, "kind", 4), (3, "width", 8), (1, "offset", 0x66)]:
            rows = copy.deepcopy(self.rows)
            rows[index][field] = value
            with self.subTest(index=index), self.assertRaises(ValueError):
                proof.verify_links(self.node, self.raw, self.source[0], rows)

    def test_cleanup_landing_order_and_short_frames(self):
        links = proof.verify_links(self.node, self.raw, self.source[0], self.rows)
        frame = self.source[-1]["frame"]
        parts, pads = proof.unwind(self.node, frame, links)
        self.assertEqual([len(r) for _, _, r in parts], [84, 77, 8])
        self.assertEqual([pad["callee"] for pad in pads if pad["action"] == 0],
                         [0x452CAF0, 0x45345B0, 0x452CAF0, 0x45345B0])
        self.assertEqual([pad["callee"] for pad in pads if pad["action"] == 1], [0x64DF4C0] * 4)
        for update in [dict(range=1335), dict(personality=""), dict(sites=frame["sites"][:-1])]:
            with self.subTest(update=update), self.assertRaisesRegex(ValueError, "unwind metadata"):
                proof.unwind(self.node, {**frame, **update}, links)

    def test_helper_gaps_stay_visible(self):
        result = proof.audit_helpers(self.node, *self.source[2:])
        self.assertEqual(len(result), 10)
        self.assertEqual(sum(r["comparison"] is None for r in result), 7)
        matched = {r["start"] for r in result if (r["comparison"] or {}).get("relocation_qualified")}
        self.assertEqual(matched, {0x3675580, 0x43BD910})
        daily = next(r for r in result if r["start"] == 0x414DF50)
        self.assertEqual(len(daily["comparison"]["non_relocation_difference_offsets"]), 452)


if __name__ == "__main__":
    unittest.main()
