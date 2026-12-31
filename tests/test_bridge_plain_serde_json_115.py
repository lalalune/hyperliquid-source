"""RE-011 #3917: bridge vote serializers of node #115 from unedited serde_json and rmp-serde."""
import contextlib
import hashlib
import io
import json
import re
import runpy
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-bridge-plain-serde-json"
REL = PACKET.relative_to(ROOT).as_posix()
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
import byte_progress  # noqa: E402
from replaced_rows import ReplacedRows  # noqa: E402

CRATES = {"serde_json-1.0.152": "src/global-constants/vendor", "rmp-serde-1.3.0": "src/node-runtime/vendor",
          "rmp-0.8.15": "src/node-runtime/vendor", "impl-serde-0.4.0": "src/node115-risk-outcome-rmp/vendor"}


class PlainSerdeJson(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = json.loads((PACKET / "records.json").read_text())["functions"]

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-plain-serde-json/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'build.sh', 'cases.json', 'compiled.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/src/lib.rs', 'harness/src/main.rs', 'harness/src/types.rs', 'harness/src/users.rs', 'library.py', 'library.sha256', 'link.sh', 'offline.log', 'placed.bin', 'rebuild.py', 'records.json', 'shards.txt'])
        rows = dict(line.split("  ")[::-1] for line in (PACKET / "MANIFEST.sha256").read_text().splitlines())
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*") if p.is_file() and "__pycache__" not in p.parts}
        self.assertEqual(set(rows), files - {"MANIFEST.sha256"})
        for name, digest in rows.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
    def test_recomputed_and_corruptions_refused(self):
        tool = runpy.run_path(str(PACKET / "rebuild.py"))
        with contextlib.redirect_stdout(io.StringIO()):
            tool["main"](["--check"])
            refused = tool["self_test"]()
        self.assertTrue(all(refused[k] for k in ("code", "field", "text", "location", "callee")), refused)

    def test_libraries_are_the_published_ones(self):
        listed = dict(line.split("  ")[::-1] for line in (PACKET / "library.sha256").read_text().splitlines())
        for crate, folder in CRATES.items():
            base = ROOT / folder / crate
            files = {p.relative_to(base).as_posix() for p in base.glob("src/**/*.rs")}
            self.assertEqual(files, {n.split("/", 1)[1] for n in listed if n.startswith(crate + "/src/")})
            for name in files:
                self.assertEqual(hashlib.sha256((base / name).read_bytes()).hexdigest(), listed[crate + "/" + name], name)

    def test_the_build_edits_no_library(self):
        text = (PACKET / "build.sh").read_text()
        self.assertNotIn("-Cpasses", text)
        self.assertEqual(re.findall(r"llvm-args=\S+", text), ["llvm-args=-import-instr-evolution-factor=0.45"])
        for path in PACKET.glob("harness/**/*"):
            if path.is_file():
                self.assertNotRegex(path.read_text(), r"#\[inline", path.name)
        self.assertNotIn("registry+", (PACKET / "harness/Cargo.lock").read_text())

    def test_registry(self):
        registry = byte_progress.load_registry(ROOT)
        chain, rows = ReplacedRows(ROOT, registry), {w["start"]: w for w in registry["windows"] if w["target"] == "node115"}
        self.assertEqual(len(self.records), 6)
        for r in self.records:
            row = chain.pinned(rows[int(r["address"], 16)], lambda w: w["source"]["path"] == REL + "/placed.bin")
            self.assertEqual((row["end"] - row["start"], row["source"]["body_sha256"]), (r["size"], r["placed_sha256"]))
            self.assertTrue(chain.compare(row)["raw_equal"])
            self.assertIn("relocations-final", row["prior_candidate"]["source"]["path"])


if __name__ == "__main__":
    unittest.main()
