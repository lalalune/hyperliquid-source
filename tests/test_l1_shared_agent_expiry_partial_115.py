"""RE-010 #3914: node #115 agent expiry sweep 0x3be8660 rebuild is PARTIAL: same size, equal up to an rbp/r13 swap."""
import importlib.util
import json
from pathlib import Path
from shutil import which
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-agent-expiry-partial"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import as_registered  # noqa: E402
EXPECTED = dict(identical=152, instructions=160, other=0, rebuild_bytes=804, register_swap_only=8, target_bytes=804)


def verifier():
    spec = importlib.util.spec_from_file_location("verifier", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class AgentExpiryPartial115Tests(unittest.TestCase):
    def test_expiry_archive_preserves_every_other_operand(self):
        v = verifier()
        body = (PACKET / "body.bin").read_bytes()
        recorded = (PACKET / "records.json").read_bytes()
        report = json.loads(recorded)
        v.check_archive(body, report, body, recorded)
        for offset in range(len(body)):
            if 0x1b7 <= offset < 0x1bb:
                continue
            bad = bytearray(body)
            bad[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "caller drift"):
                v.check_archive(bad, dict(report, source_body_sha256=v.digest(bad)), body, recorded)
        with self.assertRaisesRegex(ValueError, "archive digest"):
            v.check_archive(body, report, body, recorded + b" ")
        with self.assertRaisesRegex(ValueError, "archive digest"):
            v.check_archive(body, report, body[:0x1b7] + bytes(4) + body[0x1bb:], recorded)
        with self.assertRaisesRegex(ValueError, "records.json"):
            v.check_archive(body, dict(report, register_swap_indexes=[]), body, recorded)

    def test_swap_remove_specialization(self):
        v = verifier()
        # The alternate link placed the 734-byte version after the other two.
        body = bytearray((PACKET / "body.bin").read_bytes())
        body[0x1b7:0x1bb] = bytes.fromhex("b56c0000")
        name = v.REMOVE_NAME + "17h0123456789abcdefE"
        symbols = {0x399e0: (name, 734)}
        self.assertEqual(v.remove_destination(body, 0x32b70, symbols), 0x399e0)
        for bad in [{0x399e0: (name, 831)}, {0x399e0: (name, 1012)}, {0x399e0: (name[:-2] + "zE", 734)},
                    {0x399e0: ("other" + name, 734)}, {**symbols, 0x392a0: (name, 734)}]:
            with self.assertRaisesRegex(ValueError, "specialization"):
                v.remove_destination(body, 0x32b70, bad)
        body[0x1b7:0x1bb] = bytes.fromhex("75650000")
        with self.assertRaisesRegex(ValueError, "specialization"):
            v.remove_destination(body, 0x32b70, symbols)
        with self.assertRaisesRegex(ValueError, "target swap_remove_full"):
            v.remove_destination(body, v.START, None)

    def test_packet_replays(self):
        if which("cargo") is None or not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("cargo or the node #115 artifact is unavailable")
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             check=True, capture_output=True, text=True).stdout
        self.assertEqual(json.loads(out.strip().splitlines()[-1]), EXPECTED)

    def test_records_are_partial(self):
        records = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(records["status"], "partial")
        self.assertEqual(records["comparison"], EXPECTED)
        self.assertEqual(records["register_swap"], ["rbp", "r13"])
        self.assertEqual((records["fde"]["start"], records["fde"]["end"]), (0x3be8660, 0x3be8984))

    def test_manifest_binds_packet(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-agent-expiry-partial/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'body.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/lib.rs', 'harness/util/Cargo.toml', 'harness/util/src/lib.rs', 'link_controls.py', 'offline.log', 'placement.log', 'records.json', 'verify.py'])
        import hashlib
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_only_independent_sweep_registered(self):
        sys.path.insert(0, str(ROOT / "tools"))
        from byte_progress import load_registry
        reg = load_registry(ROOT)
        overlaps = [w for w in as_registered(reg["windows"], "RE-001-agent-expiry-3be8660") if w.get("target") == "node115"
                    and w["start"] < 0x3be8984 and w["end"] > 0x3be8660]
        self.assertEqual(len(overlaps), 1)
        row, = overlaps
        prefix = "research/work-items/RE-001-agent-expiry-3be8660/"
        self.assertEqual((row["id"], row["start"], row["end"], row["component"]),
                         ("node115-i3914-expiry-sweep-3be8660", 0x3be8660, 0x3be8984, "l1-shared"))
        self.assertNotIn("dependency", row)
        self.assertEqual(row["source"], dict(path=prefix + "bodies.bin", offset=0, length=804,
                         encoding="binary", body_sha256="df28473e63a358b11634c4732c53cfe35aac66be16786589dead058f8ff820dc"))
        self.assertEqual(row["evidence"], prefix + "census.json")
        self.assertEqual(row["relocations"], dict(path=row["evidence"], pointer=["records", 0, "relocations"]))
        partial = verifier().digest((PACKET / "body.bin").read_bytes())
        self.assertFalse([w for w in as_registered(reg["windows"], "RE-001-agent-expiry-3be8660") if w.get("target") == "node115"
                          and (w["source"]["body_sha256"] == partial
                               or PACKET.name in w["source"]["path"] + w["evidence"])])


if __name__ == "__main__":
    unittest.main()
