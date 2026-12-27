"""RE-002-i11387-typeid-version-rows: crate builds of node #115 fixed by TypeId constants (Part of #11387)."""
import contextlib, hashlib, importlib.util, io, json, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-typeid-version-rows"


def load():
    spec = importlib.util.spec_from_file_location("typeid_version_rows_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TypeIdVersionRows(unittest.TestCase):
    def test_verify(self):
        module, out = load(), io.StringIO()
        argv, sys.argv = sys.argv, ["verify.py"]
        try:
            with contextlib.redirect_stdout(out):
                self.assertEqual(module.main(), 0, out.getvalue())
        finally:
            sys.argv = argv
        self.assertIn("version control: 181 units changed one at a time, wrong outcomes=0", out.getvalue())
        self.assertIn("feature control: 181 units changed one at a time, wrong outcomes=0", out.getvalue())

    def test_type_argument_matters(self):
        module = load()
        rows, defs = module.lines(), module.types()
        at = next(i for i, t in enumerate(defs) if t.get("wraps") == "secp256k1::Error")
        for change in ({"wraps": "http::error::Error"}, {"repr": 0}, {"path": "error::ErrorImpk"}):
            changed = [*defs[:at], {**defs[at], **change}, *defs[at + 1:]]
            self.assertNotEqual(module.compute(rows, changed)[1][at], defs[at]["typeid"], change)

    def test_lifetime_and_path_matter(self):
        module = load()
        rows, defs = module.lines(), module.types()
        at = next(i for i, t in enumerate(defs) if t.get("lifetimes"))
        changed = [*defs[:at], {**defs[at], "lifetimes": 0}, *defs[at + 1:]]
        self.assertNotEqual(module.compute(rows, changed)[1][at], defs[at]["typeid"])
        for path in ("@z_forks/hyper-tls-fork", "@z_forks/hyper-fork"):   # a registry package or another directory
            for new in ("", path + "2"):
                self.assertNotEqual(module.compute([r.replace(path, new) for r in rows], defs)[1][-1], defs[-1]["typeid"], path)

    def test_agrees_with_version_table(self):
        table = json.loads((PACKET.parent / "RE-002-i11387-crate-version-table/table.json").read_text())
        rows = {r["directory"]: r for r in table["rows"]}
        for directory, build in json.loads((PACKET / "proven-rows.json").read_text()).items():
            self.assertEqual(rows[directory]["versions"], [build["version"]], directory)
            self.assertEqual(rows[directory]["features"]["resolved"], build["features"], directory)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'calibration.json', 'check_lock.py', 'generic.py', 'lock-check.log', 'offline.log', 'proven-rows.json', 'search/calibration.rs', 'search/graph_search.rs', 'search/url.tsv', 'search/url.vars', 'search/w2_search.py', 'types-w2.json', 'types.json', 'units-w2.tsv', 'units.tsv', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
