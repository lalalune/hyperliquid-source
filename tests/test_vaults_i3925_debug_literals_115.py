import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-debug-literals"


def load():
    spec = importlib.util.spec_from_file_location("vaults_i3925_debug_literals", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class VaultsDebugLiterals115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load()
        cls.placed, cls.comp, cls.delta = cls.mod.run(ROOT / "research/byte-windows.json")

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-debug-literals/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'source_slots.json', 'suffix.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_outputs_reproduce(self):
        self.assertEqual((PACKET / "placed.bin").read_bytes(), self.placed)
        self.assertEqual((PACKET / "comparison.json").read_bytes(), self.comp)

    def test_bindings(self):
        comp = json.loads(self.comp)
        self.assertEqual(comp["finish_literals"], {" }": "0x46e92e", "}": "0x46e84c"})
        self.assertGreaterEqual(len(self.mod.finish_witnesses(self.mod.BINARY.read_bytes(), vreg.load())[1]), 28)
        got = {r["id"]: [(p["offset"], p["destination"]) for p in r["placed"]] for r in comp["records"]}
        self.assertEqual(got["node115-fp-w5-vaults-44dbab0"],
                         [(55, "0x7d0947"), (69, "0x455b20"), (90, "0x7d092a"), (131, "0x7d0934")])
        self.assertEqual(got["node115-fp-w5-vaults-44e5c60"], [(176, "0x46e92e"), (197, "0x46e84c")])

    def test_wrong_literal_rejected(self):
        mod = self.mod
        blob = mod.BINARY.read_bytes()
        reg = vreg.load()
        w = mod.unwrap(next(x for x in reg["windows"] if x["id"] == mod.USER_STATE))
        body, rels = mod.source_bytes(w), mod.relocs(w)
        target = blob[w["start"] - mod.TEXT_DELTA:w["end"] - mod.TEXT_DELTA]
        swapped = mod.encode(body, w["start"], [(55, 0x7D0934, ""), (131, 0x7D0947, "")])
        left = [r for r in rels if r["offset"] not in (55, 131)]
        self.assertFalse(mod.bp.compare(swapped, target, left)["relocation_qualified"])

    def test_registry_entries(self):
        reg = vreg.load()
        by_id = {w["id"]: w for w in reg["windows"]}
        for w in self.delta:
            cur = by_id[w["id"]]
            if cur.get("placement_evidence") and cur.get("evidence") == w["evidence"]:
                for key in ("id", "component", "start", "end", "target_body_sha256"):
                    self.assertEqual(cur[key], w[key])
                self.assertFalse(cur.get("relocations"))
                start, end = cur["start"], cur["end"]
                src = cur["source"]
                self.assertEqual(src["length"], end - start)
                with self.mod.BINARY.open("rb") as f:
                    f.seek(start - self.mod.TEXT_DELTA)
                    self.assertEqual((ROOT / src["path"]).read_bytes()[src["offset"]:src["offset"] + src["length"]],
                                     f.read(end - start))
                self.assertEqual(cur["prior_candidate"], w)
                continue
            if cur.get("evidence") == f"{self.mod.REL}/comparison.json":
                self.assertEqual(cur, w)


if __name__ == "__main__":
    unittest.main()
