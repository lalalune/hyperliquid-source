"""RE-001: which symbol names the relocation engine may carry from one window to another with the same compiled body."""
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "research/work-items/RE-001-node115-relocation-engine"), str(ROOT / "tools")]
import engine  # noqa: E402

TRANSPORT = ROOT / "research/work-items/RE-012-i3911-transport-relocations-final/previous.json"
ENCODE = "_ZN11ethers_core5types11transaction6eip7126Eip71213encode_eip71217hba93b611267bbdccE"


class SharedNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        wrapper = next(w for _, doc in engine.shards() for w in doc.get("windows", [])
                       if w["target"] == "node115" and w["start"] == 0x46e1a70)
        reader = next(w for w in json.loads(TRANSPORT.read_text())["windows"] if w["start"] == 0x4773ef0)
        cls.rows = wrapper, reader
        cls.files = engine.Files()
        cls.names = engine.shared_names(cls.files, cls.rows)

    def test_another_instance_does_not_name_a_generic_callee(self):
        # 0x46e1a70 and 0x46e2460 are two instances of one wrapper with equal bytes; each calls its own encode_eip712.
        wrapper = self.rows[0]
        donor = next(w for _, doc in engine.shards() for w in doc.get("windows", [])
                     if w["target"] == "node115" and w["start"] == 0x46e2460)
        self.assertTrue(engine.lineage(self.files, wrapper) & engine.lineage(self.files, donor))
        self.assertIn(ENCODE, engine.field_names(self.files, donor)[0][23])
        self.assertFalse(engine.own_symbols(self.files, wrapper) & engine.own_symbols(self.files, donor))
        self.assertNotIn(ENCODE, self.names.get(wrapper["id"], {}))
        # Names of functions that exist once per program are still taken.
        self.assertIn("_Unwind_Resume", self.names[wrapper["id"]])

    def test_transport_copy_keeps_the_name_that_refutes_it(self):
        reader = self.rows[1]
        self.assertEqual(self.names[reader["id"]], reader["shared_names"])
        self.assertTrue(any("6StringNtNtCs_4core3fmt7Display3fmt" in n and 19 in o for n, o in self.names[reader["id"]].items()))


if __name__ == "__main__":
    unittest.main()
