"""RE-002-node115-cargo-metadata-oracle: metadata port, fixture and stored TypeId constants (Refs 3929)."""
import contextlib, hashlib, io, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-cargo-metadata-oracle"
sys.path.insert(0, str(PACKET))
import cargo_metadata  # noqa: E402


class CargoMetadataOracle(unittest.TestCase):
    def test_verify(self):
        import importlib.util
        spec = importlib.util.spec_from_file_location("cargo_metadata_oracle_verify", PACKET / "verify.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(module.main([]), 0)
        self.assertIn("139 units, equal=True", out.getvalue())

    def test_every_hashed_input_matters(self):
        base = dict(name="shlex", version="1.3.0", features=["default", "std"], profile="rel", mode="build", lto="bc",
                    kind="lib", target="shlex", deps=[])
        good = cargo_metadata.metadata(**base)
        self.assertEqual(f"{good:016x}", "01a9a8c4f355cbad")
        for change in (dict(version="1.3.1"), dict(features=["std"]), dict(profile="host"), dict(lto="obj"),
                       dict(kind="proc"), dict(deps=[1])):
            self.assertNotEqual(cargo_metadata.metadata(**{**base, **change}), good, change)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'cargo_metadata.py', 'fixture-Cargo.lock', 'fixture-Cargo.toml', 'fixture-cargo-v.tsv', 'fixture-units.tsv', 'node-units.tsv', 'offline.log', 'profile-sweep.log', 'profile_sweep.py', 'proven.json', 'target-ids.txt', 'target_ids.py', 'typeid_probe.py', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name.strip()).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
