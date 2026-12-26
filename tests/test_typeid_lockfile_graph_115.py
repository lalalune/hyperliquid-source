"""RE-002-i11389-typeid-lockfile-graph: proven http, tokio and tracing-core builds of node #115 (Refs 11389)."""
import contextlib, hashlib, importlib.util, io, json, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-typeid-lockfile-graph"


def load(name, path):
    sys.path[:0] = [str(PACKET), str(PACKET.parent / "RE-002-node115-cargo-metadata-oracle")]
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TypeIdLockfileGraph(unittest.TestCase):
    def test_verify(self):
        module, out = load("typeid_lockfile_graph_verify", PACKET / "verify.py"), io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(module.main(), 0, out.getvalue())
        self.assertIn("40 units changed one at a time, wrong outcomes=0", out.getvalue())

    def test_definition_matters(self):
        typeid = load("typeid_lockfile_graph_typeid", PACKET / "typeid.py")
        row = next(t for t in json.loads((PACKET / "types.json").read_text()) if t["path"] == "uri::InvalidUri")
        meta = "635df6f9d13670e4"
        self.assertEqual(typeid.type_id("http", meta, row).hex(), row["typeid"])
        changes = [("httq", meta, row), ("http", "635df6f9d13670e5", row), ("http", meta, {**row, "path": "uri::InvalidUrj"}),
                   ("http", meta, {**row, "non_exhaustive": True}), ("http", meta, {**row, "enum": True}),
                   ("http", meta, {**row, "variants": [["InvalidUri", "fn", [["0", None]]]]}),
                   ("http", meta, {**row, "variants": [["InvalidUri", "", [["0", "uri"]]]]})]
        for change in changes:
            self.assertNotEqual(typeid.type_id(*change).hex(), row["typeid"], change)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'calibration.json', 'offline.log', 'partial-row-typeids.json', 'README.md', 'search/known.rs', 'search/tracing_core.rs', 'search/typeid.rs', 'typeid.py', 'types.json', 'units.tsv', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
