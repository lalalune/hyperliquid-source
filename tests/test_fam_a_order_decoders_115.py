"""Recheck the RE-008-fam-a-order-decoders packet against node #115 and its own registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-fam-a-order-decoders"


class TestFamAOrderDecoders115(unittest.TestCase):
    def test_manifest_and_local_paths(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-fam-a-order-decoders/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'census.json', 'census.py', 'lane-a/cgusim.log', 'lane-a/first-diff.py', 'lane-a/levelkey-nz.log', 'lane-a/levelkey-nz6.log', 'lane-a/levelkey-px.log', 'lane-a/levelkey-rows.log', 'lane-a/levelkey.edit', 'lane-a/levelkey.sh', 'lane-a/near-u2.log', 'lane-a/near.log', 'lane-a/near.py', 'lane-a/rows.edit', 'lane-a/tsw-v0.log', 'lane-a/tsw-v1-tail.log', 'lane-a/tsw-v2-v5.log', 'lane-a/tsw.sh', 'lane-a/units.log', 'lane-a/units.py', 'lane-a/v1.edit', 'lane-a/v5.edit', 'lane-a/variants.sh', 'offline.log', 'plan.json', 'state-fields/fields.py', 'state-fields/fields.tsv', 'state-fields/runtime.py', 'state-fields/runtime.txt', 'state/Cargo.lock', 'state/Cargo.toml', 'state/b/Cargo.toml', 'state/b/src/main.rs', 'state/l/Cargo.toml', 'state/l/src/action_variants.rs', 'state/l/src/agents.rs', 'state/l/src/book.rs', 'state/l/src/bridge.rs', 'state/l/src/exch.rs', 'state/l/src/exchange.rs', 'state/l/src/family.rs', 'state/l/src/lib.rs', 'state/l/src/locus.rs', 'state/l/src/misc.rs', 'state/l/src/oracle_hip3.rs', 'state/l/src/records.rs', 'state/l/src/small.rs', 'state/l/src/spot_evm.rs', 'state/l/src/trackers.rs', 'state/l/src/votes.rs', 'state/u/Cargo.toml', 'state/u/src/lib.rs', 'wires/Cargo.lock', 'wires/Cargo.toml', 'wires/jem/Cargo.toml', 'wires/src/lib.rs', 'wires/src/main.rs', 'wires/src/outcome.rs', 'wires/src/payloads.rs', 'wires/src/types.rs', 'wires/u/Cargo.toml', 'wires/u/src/lib.rs'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)
        for h in ("state", "wires"):
            self.assertNotIn("registry+", (PKT / h / "Cargo.lock").read_text())

    def test_bodies_match_the_target(self):
        out = subprocess.run([sys.executable, str(PKT / "census.py"), "--verify"], capture_output=True, text=True, check=True).stdout
        doc = json.loads((PKT / "census.json").read_text())
        self.assertIn(f"verified {doc['windows_total']} windows {doc['bytes_total']} bytes", out)

    def test_shard_holds_exactly_the_census(self):
        doc = json.loads((PKT / "census.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows/fam-a-order-decoders.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows],
                         [(w["start"], w["end"], w["component"]) for w in doc["windows"]])

    def test_tls_rewrite_is_checked_exactly(self):
        """Windows with a GOTTPOFF field pass only with the exact linker rewrite of its three opcode bytes."""
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        doc = json.loads((PKT / "census.json").read_text())
        pool = (PKT / "bodies.bin").read_bytes()
        tls = [w for w in doc["windows"] if any(r["type"] == 22 for r in w["relocations"])]
        self.assertTrue(tls)
        target = ROOT / "artifacts/node/115/hl-node"
        if not target.exists():
            self.skipTest("target binary not present")
        sys.path.insert(0, str(ROOT / "research/work-items/RE-008-alt-state-decoders"))
        import census
        t = census.Target()
        for w in tls:
            body, tb = pool[w["offset"]:w["offset"] + w["end"] - w["start"]], t.read(w["start"], w["end"] - w["start"])
            self.assertTrue(byte_progress.compare(body, tb, w["relocations"])["relocation_qualified"])
            plain = [{k: v for k, v in r.items() if k != "relaxation"} for r in w["relocations"]]
            with self.assertRaises(ValueError):
                byte_progress.compare(body, tb, plain)
            for r in w["relocations"]:
                if r["type"] == 22:
                    self.assertEqual(body[r["offset"] - 2], 0x8b)       # compiled: mov reg, [rip+x@GOTTPOFF]
                    self.assertEqual(tb[r["offset"] - 2], 0xc7)         # linked: mov reg, imm32

    def test_locus_and_exchange_element_table(self):
        rows = [l.split("\t") for l in (PKT / "state-fields/fields.tsv").read_text().splitlines()[1:]]
        self.assertEqual([r[0] for r in rows].count("Locus"), 16)
        self.assertEqual([r[0] for r in rows].count("Exchange"), 59)
        try:
            import capstone  # noqa: F401
        except ImportError:
            self.skipTest("capstone not installed")
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("target binary not present")
        out = subprocess.run([sys.executable, str(PKT / "state-fields/fields.py")], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, (PKT / "state-fields/fields.tsv").read_text())

    def test_exchange_layout_asserts_the_target_offsets(self):
        """`exchange.rs` asserts exactly the 59 box offsets of the element table (plus the unread 16 bytes)."""
        import re
        src = (PKT / "state/l/src/exchange.rs").read_text()
        body = re.search(r"at!\((.*?)\);", src, re.S).group(1)
        asserted = {f: int(o, 16) for f, o in re.findall(r"(\w+) (0x[0-9a-f]+)", body)}
        rows = [l.split("\t") for l in (PKT / "state-fields/fields.tsv").read_text().splitlines()[1:]]
        table = {r[2]: int(r[3], 16) for r in rows if r[0] == "Exchange"}
        self.assertEqual(len(table), 59)
        self.assertEqual(asserted.pop("unread_4278"), 0x4278)
        self.assertEqual(asserted, table)
        decl = re.search(r"pub struct Exchange \{(.*?)\n\}", src, re.S).group(1)
        names = [n for n in re.findall(r"pub (\w+):", decl) if n != "unread_4278"]
        order = [r[2] for r in sorted((r for r in rows if r[0] == "Exchange"), key=lambda r: int(r[1]))]
        self.assertEqual(names, order)


if __name__ == "__main__":
    unittest.main()
