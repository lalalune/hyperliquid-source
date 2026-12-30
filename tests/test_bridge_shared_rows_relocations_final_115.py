"""RE-011 #3917: relocation fields of bridge functions that the registry has under another owner."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-shared-rows-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "research/work-items/RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
from replaced_rows import ReplacedRows, owner_moved  # noqa: E402

VALIDATOR_SET, USER_NONCE = "struct BridgeValidatorSet with 2 elements", "struct UserAndNonce with 2 elements"
# Operands whose text is not the one of the compiled type.
OTHER_TEXT = {0x208da10: (VALIDATOR_SET, 1512, 1679), 0x3a346d0: (VALIDATOR_SET, 1512, 1679), 0x20d0090: (VALIDATOR_SET, 287, 1997),
              0x3a8a1f0: (VALIDATOR_SET, 287, 1997), 0x571d250: (VALIDATOR_SET, 287, 1997), 0x47daad0: (USER_NONCE, 41, 229)}
OPEN = {start: list(at) for start, (_, *at) in OTHER_TEXT.items()}
OPEN[0x47daad0].append(301)  # the table of the stand-in type


class BridgeSharedRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads((PACKET / "comparison.json").read_text())
        cls.previous = json.loads((PACKET / "previous.json").read_text())["windows"]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-shared-rows-relocations-final/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'contradicted.json', 'offline.log', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'rows.txt', 'texts.py', 'witnesses.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 50)

    def test_counts_and_open_fields(self):
        s = self.result["summary"]
        self.assertEqual((s["windows"], s["raw_equal_windows"], s["fields"], s["placed"]), (50, 44, 2122, 2109))
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        self.assertEqual({r["start"]: [off for off, _ in r["open"]] for r in self.result["records"] if r["open"]}, OPEN)

    def test_the_open_operands_reach_the_other_text(self):
        spec = importlib.util.spec_from_file_location("shared_rows_texts", PACKET / "texts.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        image = engine.Image()
        for start, (text, *at) in OTHER_TEXT.items():
            self.assertEqual([off for off, t in module.texts(image, start) if t == text], at, hex(start))
        self.assertNotIn("BridgeValidatorSet", module.words("RE-002-node115-deps-wave-content"))
        self.assertIn("ValidatorSet", module.words("RE-002-node115-deps-wave-content"))

    def test_registry_rows_reach_these_bodies_and_keep_their_owner(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        for r, old in zip(self.result["records"], self.previous):
            self.assertEqual(r["id"], old["id"])
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin", ())
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            self.assertEqual(row["prior_candidate"]["source"], old["source"])
            prior = row["prior_candidate"]
            if not owner_moved(prior, row):  # RE-001-node115-four-list-owner-moves moved some of them later
                for field in ("component", "dependency"):
                    self.assertEqual(row.get(field), prior.get(field), "the packet changes no owner")


if __name__ == "__main__":
    unittest.main()
