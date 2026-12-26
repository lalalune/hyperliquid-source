"""RE-004 #3913: the last fees relocation fields, what their pointers reach, and the windows left out."""
import contextlib
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-relocations-final"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(PACKET), str(ROOT / "research/work-items/RE-001-node115-relocation-engine"), str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
import engine  # noqa: E402
import rebuild  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402


def load(name):
    return json.loads((PACKET / name).read_text())


class FeesRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result, cls.previous, cls.image = load("comparison.json"), load("previous.json")["windows"], engine.Image()

    def test_manifest(self):
        self.assertEqual({line.split("  ", 1)[1] for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'comparison.json', 'content.json', 'contradicted.json', 'offline.log', 'origins.json', 'packet.json', 'placed.bin', 'previous.json', 'rebuild.py', 'skipped.json', 'texts.json', 'witnesses.json'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ")
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_recomputed_result_and_controls(self):
        with contextlib.redirect_stdout(io.StringIO()):
            engine.write(PACKET, True)
            done = engine.self_test(PACKET)
        self.assertEqual(done["flipped code byte refused"], len(self.previous))
        self.assertGreater(done["moved destination refused (predicted)"], 100)

    def test_open_fields_are_the_contradicted_ones(self):
        s, known = self.result["summary"], load("contradicted.json")
        self.assertEqual(s["left_open"], {"contradicted": sum(map(len, known.values()))})
        self.assertEqual(s["fields"], s["placed"] + s["left_open"]["contradicted"])
        self.assertEqual(s["placed"], s["predicted_independently"] + s["read_from_115"])
        for r in self.result["records"]:
            self.assertEqual([str(off) for off, _ in r["open"]], sorted(known.get(r["id"], {}), key=int), hex(r["start"]))
            # Two bodies already had #115's value in the open fields (RE-001-node115-exact-copy-registration).
            self.assertEqual(r["raw_equal"], not r["open"] or r["start"] in (0x22f06c0, 0x276d1d0), hex(r["start"]))

    def test_left_out_windows_are_not_filled(self):
        skipped = load("skipped.json")
        self.assertEqual({i for i, _, _ in load("packet.json")["excluded"]}, set(skipped))
        self.assertFalse({r["id"] for r in self.result["records"]} & set(skipped))

    def test_texts_are_what_the_node_has_at_the_filled_pointers(self):
        ends = {(r["start"], f[0]): f[3] for r in self.result["records"] for f in r["fields"]}
        fields = load("content.json")["fields"]
        self.assertGreater(len(fields), 1000)
        for start, off, kind, text, how, _ in fields:
            if kind == "text":
                self.assertEqual(self.image.read(ends[start, off], len(text.encode())), text.encode(), hex(start))
            else:
                self.assertEqual(rebuild.pointed(self.image, ends[start, off]), [kind, text], hex(start))
            if kind == "Location":
                self.assertEqual(how == "library", text.startswith(("/rustc/", "/home/")))
        open_types = {(r["start"], off) for r in self.result["records"] for off, _ in r["open"]}
        self.assertFalse(open_types & {(f[0], f[1]) for f in fields})

    def test_content_table_is_reproduced(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(rebuild.content(False), load("content.json")["fields"])

    def test_registry_rows_reach_these_bodies(self):
        registry = byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, registry)
        rows = {w["id"]: w for w in registry["windows"]}
        old = {r["id"]: r for r in self.previous}
        for r in self.result["records"]:
            same = ("id", "target", "start", "end", "target_body_sha256")  # an owner change keeps the body
            row = chain.pinned(rows[r["id"]], lambda w: w["source"]["path"] == REL + "/placed.bin", same)
            self.assertEqual((row["start"], row["end"], row["source"]["body_sha256"]), (r["start"], r["end"], r["source_body_sha256"]))
            self.assertEqual(chain.compare(row)["raw_equal"], r["raw_equal"])
            stored = rows[r["id"]]  # as written: the chain hands a newer row's relocations down to a row without any
            while stored["source"]["path"] != REL + "/placed.bin":
                stored = stored["prior_candidate"]
            self.assertEqual(bool(stored.get("relocations")), bool(r["relocations"]))
            self.assertEqual(row["prior_candidate"]["source"], old[r["id"]]["source"])


if __name__ == "__main__":
    unittest.main()
