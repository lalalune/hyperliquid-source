"""Node 115 rmp-serde bytes-as-sequence next_element_seed for two outcome structs: evidence, registry rows and corruption controls."""
import contextlib
import hashlib
import importlib.util
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-p19-bytes-seq-elements"


def load_census():
    sys.path.insert(0, str(PACKET))
    try:
        for name in ("objects", "target"):
            sys.modules.pop(name, None)
        spec = importlib.util.spec_from_file_location("p19_bytesseqelem_census", PACKET / "census.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(PACKET))
        for name in ("objects", "target"):
            sys.modules.pop(name, None)


class P19BytesSeqElements(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.rows = cls.census.load()

    def test_committed_evidence(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.census.verify()

    def test_registry_rows(self):
        shard = json.loads((ROOT / self.census.SHARD).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["target_body_sha256"]) for w in shard],
                         [(r["start"], r["end"], r["target_body_sha256"]) for r in self.rows])
        self.assertTrue(all(w["dependency"] == "vendored-crates" for w in shard))

    def test_changed_code_byte_is_rejected(self):
        target = self.census.Target()
        blob = (PACKET / "bodies.bin").read_bytes()
        for row in self.rows[:5]:
            size = row["end"] - row["start"]
            body = bytearray(blob[row["source_offset"]:row["source_offset"] + size])
            field = set(i for r in row["relocations"] for i in range(r["offset"], r["offset"] + 4))
            body[next(i for i in range(size) if i not in field)] ^= 1
            result = self.census.compare(bytes(body), target.at(row["start"], size), row["relocations"])
            self.assertFalse(result["relocation_qualified"])

    def test_only_next_element_seed_is_credited(self):
        name = "_RINvXsQ_NtNtCsaDQGWLvFGwe_10serde_core2de5valueINtB6_15SeqDeserializerINtNtNtNtCsgEmfK2I1SDS_4core4iter8adapters6copied6CopiedINtNtNtB1f_5slice4iter4IterhEENtNtCs9LuFHPcYzPR_9rmp_serde6decode5ErrorENtB8_9SeqAccess17next_element_seedINtNtB1f_6marker11PhantomDataNtNtCs4DpXjRQWlpv_16alt_state_decode11oracle_hip314OutcomeTrackerEEB4f_"
        self.assertEqual(self.census.upstream(name), "serde_core")
        self.assertEqual(self.census.element(name), "OutcomeTracker")
        self.assertIsNone(self.census.upstream(name.replace("17next_element_seed", "12next_element")))
        self.assertEqual([(r["start"], r["element"], r["frame"]) for r in self.rows],
                         [(0x4e15500, "SettledOutcomeHistory", 0x170), (0x4e16260, "OutcomeTracker", 0x230)])
        self.assertTrue(all(r["end"] - r["start"] == 241 for r in self.rows))

    def test_visitor_text_is_checked(self):
        target = self.census.Target()
        for row in self.rows:
            self.assertEqual(self.census.expecting(target, row["operands"]), (row["vtable"], "struct " + row["element"]))
            self.assertTrue(self.census.template_ok(target, row["operands"]))
        swapped = [dict(o, destination=self.rows[1]["vtable"]) if "vtable" in o else o for o in self.rows[0]["operands"]]
        self.assertNotEqual(self.census.expecting(target, swapped)[1], "struct " + self.rows[0]["element"])

    def test_operands_resolve(self):
        for row in self.rows:
            roles = sorted(o.get("label_role") for o in row["operands"] if o.get("label_role"))
            self.assertEqual(roles, ["same"])
            self.assertEqual(sum("location" in o for o in row["operands"]), 1)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-p19-bytes-seq-elements/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.py', 'objects.py', 'offline.log', 'records.json', 'target.py'])
        listed = dict(reversed(x.split("  ", 1)) for x in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = [p for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts and p.name != "MANIFEST.sha256"]
        self.assertEqual(sorted(listed), sorted(p.relative_to(PACKET).as_posix() for p in files))
        for name, value in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), value, name)


if __name__ == "__main__":
    unittest.main()
