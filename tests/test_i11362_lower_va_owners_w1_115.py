"""Regression checks for issue #11362 Slice 1 lower-VA (< 0x4000000) ownership resolution."""
import csv
import hashlib
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-function-owners"
UPPER_PACKET = ROOT / "research/work-items/RE-001-i11362-upper-va-owners-w2"
LOWER_CEILING = 0x4000000
TARGET_BIN = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def read_tsv(path: Path):
    with path.open() as fh:
        return list(csv.DictReader(fh, delimiter="\t"))


class LowerVaOwnersSlice1Test(unittest.TestCase):
    def test_summary_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-function-owners/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'abci-lead-moves.log', 'abci_moves.py', 'agreed-vaults-moves.tsv', 'agreed_vaults_moves.py', 'blind-promoted.tsv', 'blind.py', 'blind.tsv', 'bridge-lead-moves.log', 'bridge_moves.py', 'decode.py', 'dex-registry-inventory.tsv', 'double-claims.tsv', 'exchange-lead-moves.log', 'exchange_moves.py', 'features.py', 'gaps.tsv', 'info-api-lead-moves.log', 'info_api_moves.py', 'l1-shared-lead-moves.log', 'l1_shared_moves.py', 'label-review.tsv', 'label_review.py', 'labels.py', 'largest.tsv', 'move-review-2.tsv', 'move-review.tsv', 'moved-windows.tsv', 'moved.py', 'node-runtime-lead-moves.log', 'node_runtime_moves.py', 'offline.log', 'orderbook-lead-moves.log', 'orderbook_moves.py', 'owners-patch.tsv', 'owners.py', 'owners.tsv.gz', 'payload-evidence.tsv', 'per-owner.tsv', 'proposed-moves.tsv', 'risk-lead-moves.log', 'risk_moves.py', 'slice1-dep-conflicts.tsv', 'slice1-drop-glue.tsv', 'slice1-lower-double-claims.tsv', 'slice1-lower-owners.log', 'slice1-lower-registered-unknowns.tsv', 'slice1-lower-summary.json', 'slice1-lower-unregistered-unknowns.tsv', 'slice1-other-component.tsv', 'slice1-settlements.log', 'slice1-type-settlements.tsv', 'slice1_lower_owners.py', 'slice1_settlements.py', 'storage-lead-moves.log', 'storage_moves.py', 'summary.json', 'suspects.py', 'suspects.tsv', 'tag-moves.tsv', 'tag_moves.py', 'tracker-serializers.tsv', 'transport-lead-moves.log', 'type-owners.tsv', 'type-rulings.tsv', 'type_table.py'])
        summary = json.loads((PACKET / "slice1-lower-summary.json").read_text())
        self.assertEqual(summary["target_sha256"], TARGET_SHA)
        self.assertEqual(summary["lower_ceiling_va"], f"{LOWER_CEILING:#x}")
        self.assertEqual(summary["lower_registered_unknowns"]["remaining_unknown"], 0)
        self.assertEqual(
            summary["lower_open_double_claims"]["unique_owner_assigned"],
            summary["lower_open_double_claims"]["total"],
        )
        self.assertEqual(
            summary["lower_unregistered_unknowns"]["resolved_with_owner"]
            + summary["lower_unregistered_unknowns"]["statically_indeterminate_with_reason"],
            summary["lower_unregistered_unknowns"]["total"],
        )

        manifest = {}
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            sha, name = line.split(None, 1)
            manifest[name] = sha
        for fname in (
            "slice1_lower_owners.py",
            "slice1-lower-registered-unknowns.tsv",
            "slice1-lower-double-claims.tsv",
            "slice1-lower-unregistered-unknowns.tsv",
            "slice1-lower-summary.json",
            "slice1-lower-owners.log",
        ):
            self.assertIn(fname, manifest, f"{fname} missing from MANIFEST.sha256")
            self.assertEqual(hashlib.sha256((PACKET / fname).read_bytes()).hexdigest(), manifest[fname], fname)

    def test_bounds_uniqueness_and_disjoint_from_upper_slice(self):
        valid_comps = {"component:" + c["id"] for c in json.loads((ROOT / "research/components.json").read_text())["components"]}
        lower_vas = set()
        for fname in (
            "slice1-lower-registered-unknowns.tsv",
            "slice1-lower-double-claims.tsv",
            "slice1-lower-unregistered-unknowns.tsv",
        ):
            rows = read_tsv(PACKET / fname)
            self.assertGreater(len(rows), 0, fname)
            seen = set()
            for r in rows:
                va = int(r["start_va"], 16)
                end = int(r["end_va"], 16)
                sz = int(r["size"])
                self.assertLess(va, LOWER_CEILING, f"{fname} VA {va:#x} >= {LOWER_CEILING:#x}")
                self.assertEqual(end - va, sz)
                self.assertGreater(sz, 0)
                self.assertNotIn(va, seen)
                seen.add(va)
                lower_vas.add(va)
                self.assertTrue(r["evidence"].strip(), f"empty evidence at {va:#x}")
                if r["resolved_class"] == "unknown":
                    self.assertEqual(r["resolved_owner"], "")
                else:
                    own = r["resolved_owner"]
                    self.assertTrue(own.startswith(("component:", "crate:", "sysroot:", "native:")))
                    if own.startswith("component:"):
                        self.assertIn(own, valid_comps)

        if UPPER_PACKET.is_dir():
            upper_vas = set()
            for fname in (
                "upper-registered-unknowns.tsv",
                "upper-double-claims.tsv",
                "upper-unregistered-unknowns.tsv",
            ):
                for r in read_tsv(UPPER_PACKET / fname):
                    upper_vas.add(int(r["start_va"], 16))
            self.assertEqual(lower_vas & upper_vas, set(), "Slice 1 and Slice 2 VAs must be disjoint")

    def test_key_binary_backed_attributions(self):
        reg = {int(r["start_va"], 16): r for r in read_tsv(PACKET / "slice1-lower-registered-unknowns.tsv")}
        self.assertEqual(reg[0x1774e40]["resolved_owner"], "component:constants")
        self.assertEqual(reg[0x16a0990]["resolved_owner"], "crate:ethers_core")
        self.assertEqual(reg[0x14cca10]["resolved_owner"], "crate:anyhow")
        self.assertEqual(reg[0x2aaf1c0]["resolved_owner"], "sysroot:core")
        self.assertEqual(reg[0x14e5aa0]["resolved_owner"], "crate:futures_task")
        self.assertEqual(reg[0x15c0bc0]["resolved_owner"], "crate:tracing_core")
        self.assertEqual(reg[0x15c3470]["resolved_owner"], "crate:tokio")
        self.assertEqual(reg[0x15cd510]["resolved_owner"], "crate:hyper")
        self.assertEqual(reg[0x2e4beb0]["resolved_owner"], "crate:hyper")
        self.assertEqual(reg[0x2ede1b0]["resolved_owner"], "crate:impl_serde")

        unreg = {int(r["start_va"], 16): r for r in read_tsv(PACKET / "slice1-lower-unregistered-unknowns.tsv")}
        self.assertEqual(unreg[0x15d86b0]["resolved_owner"], "component:foundation")
        self.assertEqual(unreg[0x16bffa0]["resolved_owner"], "component:evm-rpc")
        self.assertEqual(unreg[0x1720370]["resolved_owner"], "crate:alloy_consensus")
        self.assertEqual(unreg[0x2330440]["resolved_owner"], "component:abci")
        self.assertEqual(unreg[0x2b0b1c0]["resolved_owner"], "crate:hyper")
        self.assertEqual(unreg[0x2b0cc50]["resolved_owner"], "crate:hyper")
        self.assertEqual(unreg[0x3c07de0]["resolved_owner"], "component:assets")
        self.assertEqual(unreg[0x3d70db0]["resolved_owner"], "component:exchange")
        self.assertEqual(unreg[0x3d3b380]["resolved_owner"], "component:exchange")

        dc = {int(r["start_va"], 16): r for r in read_tsv(PACKET / "slice1-lower-double-claims.tsv")}
        self.assertEqual(dc[0x23da5f0]["resolved_owner"], "component:orderbook")
        self.assertEqual(dc[0x23dafd0]["resolved_owner"], "component:orderbook")
        self.assertEqual(dc[0x2af6580]["resolved_owner"], "component:consensus")
        self.assertEqual(dc[0x369a480]["resolved_owner"], "component:exchange")
        self.assertEqual(dc[0x36abb10]["resolved_owner"], "component:node-runtime")

    def test_self_test_negative_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET / "slice1_lower_owners.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("SELF_TEST_OK: 1 positive + 5/5 negative controls passed", proc.stdout)

    def test_target_elf_got_slots_and_literals(self):
        if not TARGET_BIN.is_file() or TARGET_BIN.stat().st_size < 1_000_000:
            self.skipTest("target binary hl-node #115 not materialized locally")
        data = TARGET_BIN.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), TARGET_SHA)
        self.assertIn(b"tokio_spawn_forever_scheduled", data)
        self.assertIn(b"Response is too big", data)
        self.assertIn(b"active outcome limit exceeded", data)

        # Verify key R_X86_64_RELATIVE GOT slots directly in ELF .rela.dyn
        sys.path.insert(0, str(ROOT / "tools"))
        import elf_index
        rela = next(s for s in elf_index.sections(data) if s["name"] == ".rela.dyn")
        got_map = {}
        off = rela["offset"]
        end = off + rela["size"]
        while off + 24 <= end:
            r_offset, r_info, r_addend = struct.unpack_from("<QQq", data, off)
            if (r_info & 0xFFFFFFFF) == 8:  # R_X86_64_RELATIVE
                got_map[r_offset] = r_addend
            off += 24
        self.assertEqual(got_map.get(0x64e21c8), 0x16bffa0)
        self.assertEqual(got_map.get(0x64e2258), 0x1720370)
        self.assertEqual(got_map.get(0x64e7950), 0x369a480)
        self.assertEqual(got_map.get(0x64e7e10), 0x3c07de0)
        self.assertEqual(got_map.get(0x64e87f0), 0x36abb10)


if __name__ == "__main__":
    unittest.main()
