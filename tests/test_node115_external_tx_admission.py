"""RE-012-node115-external-tx-admission: re-derive the #115 count-step and teardown vectors."""

import hashlib
import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-external-tx-admission"


def table(name):
    lines = (PACKET / name).read_text(encoding="utf-8").splitlines()
    header = lines[0].split("\t")
    return [dict(zip(header, line.split("\t"))) for line in lines[1:]]


class ExternalTxAdmission(unittest.TestCase):
    def test_verify_reproduces_retained_tables(self):
        done = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(done.stdout.rstrip().endswith("PASS"), done.stdout)

    def test_both_builders_agree_except_the_port(self):
        rows = table("vectors.tsv")
        network = [r for r in rows if r["builder"] == "network"]
        external = [r for r in rows if r["builder"] == "external_tx"]
        self.assertEqual((len(network), len(external)), (20, 20))
        same = ("family", "address", "count_in", "outcome", "count_out", "key_variant", "key_addr")
        for a, b in zip(network, external):
            self.assertEqual([a[c] for c in same], [b[c] for c in same])
        for r in rows:
            exempt = r["family"] == "v4" and r["address"] == "127.0.0.1"
            self.assertEqual(r["outcome"] == "admitted", int(r["count_in"]) < 2 or exempt, r)
            self.assertEqual(r["key_port"], r["listener_port"], r)

    def test_mapped_loopback_keeps_the_full_ipv6_key(self):
        rows = [r for r in table("vectors.tsv") if r["address"] == "::ffff:7f00:1"]
        self.assertCountEqual([r["builder"] for r in rows], ["network", "external_tx"])
        for row in rows:
            self.assertEqual((row["family"], row["key_variant"], row["key_addr"]),
                             ("v6", "1", "00000000000000000000ffff7f000001"))
            self.assertEqual((row["count_in"], row["outcome"]), ("2", "rejected"))

    def test_teardown_saturates_at_zero(self):
        for r in table("teardown.tsv"):
            if r["lookup"] == "found":
                self.assertEqual(int(r["count_out"]), max(int(r["count_in"]) - 1, 0), r)
            else:
                self.assertEqual(r["count_out"], "untouched", r)

    def test_every_control_changes_vectors(self):
        lines = (PACKET / "controls.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(lines), 10)
        for line in lines:
            self.assertRegex(line.split("\t")[3], r"^changed [1-9][0-9]*/20 vectors$", line)
        log = (PACKET / "rust-controls.log").read_text(encoding="utf-8").splitlines()
        self.assertEqual(len(log), 9)
        self.assertTrue(all(line.split("\t")[1] == "killed" for line in log[1:]), log)

    def test_local_decoder_refuses_other_forms(self):
        spec = importlib.util.spec_from_file_location("re012_external_tx_verify", PACKET / "verify.py")
        module = importlib.util.module_from_spec(spec)
        sys.dont_write_bytecode = True
        spec.loader.exec_module(module)
        for raw in (bytes([0x0F, 0x05]), bytes([0x0F, 0xB0, 0x4B, 0x10])):  # syscall; cmpxchg without lock
            with self.assertRaises(module.Mismatch):
                module.decode_local(lambda at, n, raw=raw: (raw + bytes(16))[:n], 0)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-external-tx-admission/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'controls.tsv', 'facts.tsv', 'mapped-replay.log', 'rust-controls.log', 'rust_controls.py', 'teardown.tsv', 'vectors.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
