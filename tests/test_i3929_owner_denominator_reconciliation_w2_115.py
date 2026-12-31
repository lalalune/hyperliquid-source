"""Offline verification & negative controls for RE-001-i3929-owner-denominator-reconciliation-w2 (#3929)."""
import hashlib
import importlib.util
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT / "research/work-items/RE-001-i3929-owner-denominator-reconciliation-w2"
)


def _load_reconcile():
    spec = importlib.util.spec_from_file_location(
        "i3929_owner_denominator_reconcile_w2", PACKET_DIR / "reconcile.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


reconcile = _load_reconcile()


class TestI3929OwnerDenominatorReconciliationW2115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3929-owner-denominator-reconciliation-w2/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'per-component.tsv', 'reconcile.py', 'reconciliation.json'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split("  ", 1)
            for line in manifest.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 5)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f"missing {name}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")

    def test_live_reconciliation_and_sysroot_ordering_invariants(self):
        owners_gz = (
            REPO_ROOT
            / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
        )
        if owners_gz.read_bytes().startswith(b"version https://git-lfs"):
            self.skipTest("owners.tsv.gz is a Git LFS pointer; run git lfs pull")

        owners_labels = reconcile._load_owners_labels_module(REPO_ROOT)
        committed = reconcile.load_json(PACKET_DIR / "reconciliation.json")
        live = reconcile.build_reconciliation(REPO_ROOT)
        reconcile.assert_invariants(committed, owners_labels)
        reconcile.assert_invariants(live, owners_labels)

        self.assertEqual(live["fde_global_partition"]["total_fdes"], 135_313)
        self.assertEqual(live["fde_global_partition"]["total_fde_bytes"], 82_661_417)
        self.assertEqual(live["denominator_summary"]["components_count"], 23)
        self.assertEqual(
            live["denominator_summary"]["invalid_identity_gates_without_denominator"], []
        )
        self.assertGreaterEqual(
            live["denominator_summary"]["declared_total_function_windows_count"], 18
        )
        self.assertEqual(
            reconcile.crate_of_sysroot_ordered(
                "<alloc::vec::Vec<u8> as core::ops::Drop>::drop", owners_labels
            ),
            "alloc",
        )
        self.assertEqual(
            reconcile.crate_of_sysroot_ordered(
                "<&std::sys::process::unix::unix::ExitStatus as core::fmt::Debug>::fmt",
                owners_labels,
            ),
            "std",
        )

    def test_negative_corruption_controls_fail_closed(self):
        owners_gz = (
            REPO_ROOT
            / "research/work-items/RE-001-node115-function-owners/owners.tsv.gz"
        )
        if owners_gz.read_bytes().startswith(b"version https://git-lfs"):
            self.skipTest("owners.tsv.gz is a Git LFS pointer; run git lfs pull")

        owners_labels = reconcile._load_owners_labels_module(REPO_ROOT)
        live = reconcile.build_reconciliation(REPO_ROOT)
        controls = reconcile.run_negative_controls(live, owners_labels)
        self.assertEqual(len(controls), 6)


if __name__ == "__main__":
    unittest.main()
