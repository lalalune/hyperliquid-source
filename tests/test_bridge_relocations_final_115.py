"""RE-011 #3917: the last relocation fields of the bridge windows."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
ENGINE = ROOT / "research/work-items/RE-001-node115-relocation-engine"
sys.path[:0] = [str(ENGINE), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

# These reuse the body of the deposit vote {user, usd}; #115 writes a row {user, wei} there.
WRONG_INSTANCE = (0x2771420, 0x36cbdb0, 0x593f610)


class BridgeRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((PACKET / "comparison.json").read_text())
        cls.previous = json.loads((PACKET / "previous.json").read_text())["windows"]

    def test_manifests(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'contradicted.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'witnesses.json'])
        for packet in (PACKET,):
            lines = [line.split("  ") for line in (packet / "MANIFEST.sha256").read_text().splitlines()]
            for digest, name in lines:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 50)

    def test_counts_and_open_fields(self):
        s = self.result["summary"]
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        self.assertEqual(s["fields"], s["placed"] + sum(s["left_open"].values()))
        self.assertEqual(s["left_open"], {"contradicted": 54})
        for r in self.result["records"]:
            wrong = r["start"] in WRONG_INSTANCE
            self.assertEqual((r["raw_equal"], bool(r["open"]), bool(r["fields"])), (not wrong, wrong, not wrong), hex(r["start"]))

    def test_three_windows_write_another_key_than_their_source(self):
        image = engine.Image()
        key = lambda start: image.read(start + 226 + int.from_bytes(image.read(start + 222, 4), "little", signed=True), 3)
        self.assertEqual(key(0x44d3d10), b"usd")
        for start in WRONG_INSTANCE:
            self.assertEqual(image.starts[start], image.starts[0x44d3d10])
            self.assertEqual(key(start), b"wei")

    def test_index_pins_match_the_shards(self):
        pins = json.loads((ROOT / engine.INDEX).read_text())["evidence_sha256"]
        for path in {r["shard"] for r in self.previous} & set(pins):
            self.assertEqual(hashlib.sha256((ROOT / path).read_bytes()).hexdigest(), pins[path], path)

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        old = {r["id"]: r for r in self.previous}
        for r in self.result["records"]:
            if not r["fields"]:
                self.assertFalse(rows[r["id"]]["source"]["path"].startswith(REL + "/"))
                continue
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            self.assertEqual(bool(row.get("relocations")), bool(r["relocations"]))
            self.assertEqual(row["prior_candidate"]["source"], old[r["id"]]["source"])


if __name__ == "__main__":
    unittest.main()
