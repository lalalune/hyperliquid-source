"""RE-015 (issue 3909): node 115 action-wire error message helper 0x25f77a0, relocation-qualified rebuild."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-node115-action-error-describe"
_SPEC = importlib.util.spec_from_file_location("re015_action_error_describe_verify", PACKET / "verify.py")
verify = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(verify)
WINDOW_ID = "node115-action-wire-error-describe-25f77a0"


class ActionErrorDescribeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rec = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        cls.ours = (PACKET / "ours.bin").read_bytes()
        cls.computed = verify.analyze()

    def test_manifest(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-action-error-describe/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/errs/Cargo.toml', 'harness/errs/src/lib.rs', 'harness/msgs/Cargo.toml', 'harness/msgs/src/lib.rs', 'offline.log', 'ours.bin', 'ours.json', 'records.json', 'verify.py'])
        lines = [x for x in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines() if x.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_records_reproduce_from_node(self) -> None:
        self.assertEqual(self.computed, self.rec)

    def test_function(self) -> None:
        f = self.rec["function"]
        self.assertEqual((f["start"], f["end"], f["size"]), ("0x25f77a0", "0x25f79ea", 586))
        self.assertTrue(f["relocation_qualified"])
        self.assertEqual((f["relocation_fields"], f["raw_equal_bytes"], f["internal_branches"]), (24, 490, 5))
        self.assertEqual(f["ours_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(sorted({r["kind"] for r in self.rec["relocations"]}), [2, 4, 9])

    def test_operands_identified(self) -> None:
        checks = [r["check"] for r in self.rec["operands"]]
        self.assertEqual(len(checks), 24)
        self.assertTrue(any(c.startswith("jump table: 418 entries") for c in checks))
        self.assertEqual(sum("node115-fp-action-wire-display-46ef710" in c for c in checks), 2)
        self.assertEqual(sum(c == "STATIC_CONFIG LazyLock cell" for c in checks), 2)
        lookup, = [r for r in self.rec["operands"] if r["node_target"] == "0x64e5fa8"]
        self.assertEqual(lookup["got_destination"], "0x46f3210")
        self.assertEqual(lookup["check"], "registered window node115-action-wire-public-code-46f3210 (action-wire)")
        self.assertEqual(lookup["public_codes"]["table"], "0x7de728")
        self.assertEqual(lookup["public_codes"]["entries"], 418)
        proof = json.loads((PACKET.with_name("RE-010-i3912-action-public-codes") / "record.json").read_bytes())
        self.assertEqual(lookup["public_codes"]["sha256"], hashlib.sha256(bytes.fromhex(proof["table_hex"])).hexdigest())

    def test_twins_not_credited(self) -> None:
        for t in self.rec["twins"]:
            self.assertTrue(t["relocation_qualified"])
            self.assertTrue(t["jump_table_equal"])
            self.assertFalse(t["credited"])
        shards = [json.loads(p.read_text(encoding="utf-8")) for p in (ROOT / "research/byte-windows").glob("*.json")]
        for t in self.rec["twins"]:
            va = int(t["start"], 16)
            self.assertFalse(any(w["start"] <= va < w["end"] and w.get("target") == "node115" and "RE-015-node115-action-error-describe" in w["source"]["path"]
                                 for s in shards for w in s["windows"]))

    def test_registry_entry(self) -> None:
        shard = json.loads((ROOT / "research/byte-windows/fp-action-wire.json").read_text(encoding="utf-8"))
        hits = [w for w in shard["windows"] if w["id"] == WINDOW_ID]
        if not hits:
            # The lower Wave 1 withdrawal removed this window. Keep checking
            # its precise extent and identity against the withdrawal record.
            packet = PACKET.with_name("RE-005-node115-wire-low-wave1-withdrawal")
            audit = json.loads((packet / "records.json").read_bytes())
            self.assertEqual(audit["target_sha256"], verify.TARGET_SHA256)
            row, = [r for r in audit["records"] if r["id"] == WINDOW_ID]
            self.assertEqual((row["start"], row["end"]), (verify.FN_VA, verify.FN_END))
            self.assertEqual(row["target_body_sha256"], self.rec["function"]["node_sha256"])
            self.assertTrue(row["source"]["path"].endswith("action-wire-relocations-wave1/placed.bin"))
            self.assertFalse(any(w["target"] == "node115" and w["start"] == verify.FN_VA
                                 for w in shard["windows"]))
            return
        self.assertEqual(len(hits), 1)
        w = hits[0]
        self.assertEqual((w["start"], w["end"], w["component"]), (verify.FN_VA, verify.FN_END, "action-wire"))
        self.assertEqual(w["target_body_sha256"], self.rec["function"]["node_sha256"])
        self.assertNotIn("/placed.", w["source"]["path"])
        while w["evidence"] != str((PACKET / "records.json").relative_to(ROOT)):
            prior = w["prior_candidate"]
            for key in ("id", "component", "target", "start", "end", "target_body_sha256"):
                self.assertEqual(prior[key], w[key])
            w = prior
        self.assertEqual(w["source"]["body_sha256"], hashlib.sha256(self.ours).hexdigest())
        self.assertEqual(w["relocations"], dict(path="research/work-items/RE-015-node115-action-error-describe/records.json", pointer=["relocations"]))


if __name__ == "__main__":
    unittest.main()
