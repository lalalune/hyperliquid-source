"""finite-ratio-verify-duplicate-json-key: regression test (seri227)."""
import ast
import json
import tempfile
import unittest
from pathlib import Path

TARGET = (Path(__file__).resolve().parents[1]
          / "src/node115-finite-ratio-clamp/verify_vectors.py")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VECTOR = {"name": "v", "numerator_bits": 1, "divisor_bits": 2,
          "status": 0, "xmm0_bits": 3}


def load(records, fixture):
    tree = ast.parse(TARGET.read_text(encoding="utf-8"))
    nodes = [n for n in tree.body if isinstance(n, ast.FunctionDef)]
    ns = {"json": json, "Path": Path, "RECORDS": records,
          "FIXTURE": fixture, "TARGET_SHA256": SHA}
    exec(compile(ast.Module(body=nodes, type_ignores=[]), str(TARGET), "exec"), ns)
    return ns["main"]


class RegressionTests(unittest.TestCase):
    def run_main(self, records_text):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        records = root / "records.json"
        records.write_text(records_text)
        fixture = root / "target-vectors.tsv"
        fixture.write_text("v\t1\t2\t0\t3\n" * 28)
        return load(records, fixture)

    def records(self, release):
        return json.dumps({"target": {"release": release, "sha256": SHA},
                           "vectors": [VECTOR] * 28})

    def test_well_formed_records(self):
        self.run_main(self.records(115))()

    def test_float_release_rejected(self):
        with self.assertRaises(SystemExit):
            self.run_main(self.records(115.0))()

    def test_duplicate_key_rejected(self):
        # The first release is wrong; a duplicate key must not let the
        # second value silently replace it.
        text = ('{"target": {"release": 999, "release": 115, "sha256": "%s"},'
                ' "vectors": %s}' % (SHA, json.dumps([VECTOR] * 28)))
        with self.assertRaises(SystemExit):
            self.run_main(text)()


if __name__ == "__main__":
    unittest.main()
