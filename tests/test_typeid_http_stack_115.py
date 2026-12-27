"""RE-002-i11389-typeid-http-stack: proven h2, hyper, axum-core, native-tls, serde_json and tokio-util builds (Refs 11389)."""
import contextlib, hashlib, importlib.util, io, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-typeid-http-stack"


def load():
    spec = importlib.util.spec_from_file_location("typeid_http_stack_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class TypeIdHttpStack(unittest.TestCase):
    def test_verify(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(load().main(), 0, out.getvalue())
        self.assertEqual(out.getvalue(), (PACKET / "offline.log").read_text())

    def test_one_wrong_input_changes_the_metadata(self):
        module = load()
        lines = (module.GRAPH / "units.tsv").read_text().splitlines() + (PACKET / "units.tsv").read_text().splitlines()
        want = {"h2": "82ad4759a093441a", "hyper": "3e2ce94a3159ca53", "native-tls": "c1ab9c6d8f0679c3"}
        values = module.cargo_metadata.evaluate(lines)
        self.assertEqual({k: values[k] for k in want}, want)
        for old, new in (("\t2.7.4\t", "\t2.7.5\t"), ("release_max_level_off,", ""), ("\t0.4.22\t", "\t0.4.27\t")):
            changed = [r.replace(old, new) if r.split("\t")[0] in ("memchr", "log") else r for r in lines]
            self.assertNotEqual(changed, lines)
            self.assertNotEqual(module.cargo_metadata.evaluate(changed)["h2"], want["h2"], old)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'offline.log', 'search/axum.rs', 'search/graph.rs', 'types.json', 'units.tsv', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
