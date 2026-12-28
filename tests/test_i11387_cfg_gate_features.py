"""RE-002-i11387-cfg-gate-features: features that source gates prove for node #115 (Part of #11387)."""
import hashlib, json, subprocess, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11387-cfg-gate-features"
sys.path.insert(0, str(PACKET))
import gates  # noqa: E402

LIB = """#[cfg(feature = "a")]
fn f<T, U>(x: [T; 1], y: U) -> T { x[0] }
#[cfg(not(feature = "b"))]
mod m;
macro_rules! cfg_c { ($($i:item)*) => { $( #[cfg(all(feature = "c", unix))] $i )* } }
cfg_c! { fn g() { panic!("a // \\" {") } }
fn h() { #[cfg(any(feature = "a", feature = "d"))] { one(); }
\ttwo(); /* #[cfg(test)] */ }
macro_rules! cfg_e { ($($i:item)*) => { cfg_feature! { #![all(feature = "e", feature = "g")] $($i)* } }; }
cfg_e! { fn k() { three() } }
cfg_feature! { #![feature = "h"] fn l() { four() } }
"""


class CfgGates(unittest.TestCase):
    def test_gates(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text(LIB)
            (root / "src/m.rs").write_text("#![cfg(feature = \"e\")]\nfn k() { x[1] }\n")
            got = gates.gates(root)
        state = lambda *place: gates.decide(gates.at(got, *place), {})
        self.assertEqual(state("src/lib.rs", 2, 36), {"a": True})
        self.assertEqual(state("src/m.rs", 2, 10), {"b": False, "e": True})
        self.assertEqual(state("src/lib.rs", 6, 19), {"c": True})
        self.assertEqual(state("src/lib.rs", 10, 19), {"e": True, "g": True})
        self.assertEqual(state("src/lib.rs", 11, 43), {"h": True})
        self.assertEqual(state("src/lib.rs", 7, 54), {})  # either feature is enough
        self.assertEqual(gates.decide(gates.at(got, "src/lib.rs", 7, 54), {"d": False}), {"a": True})
        self.assertEqual(gates.at(got, "src/lib.rs", 8, 2), [])
        self.assertEqual(gates.at(got, "src/lib.rs", 8, 5), [])  # a tab counted as four columns
        self.assertIsNone(gates.at(got, "src/lib.rs", 8, 3))

    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "observe.py"), "--check"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        doc = json.loads((PACKET / "witnesses.json").read_text())
        got = {(w["directory"], w["feature"]): w["state"] for w in doc["witnesses"]}
        self.assertEqual(got["serde_json", "float_roundtrip"], "off")
        self.assertEqual(got["secp256k1-0.30.0", "global-context"], "on")
        self.assertNotIn(("log4rs", "file_appender"), got)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11387-cfg-gate-features/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'gates.py', 'observe.py', 'offline.log', 'rejected.tsv', 'witnesses.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
