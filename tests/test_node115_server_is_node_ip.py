"""RE-012-node115-server-is-node-ip: re-derive what #115 `server_is_node_ip` checks and its route."""

import hashlib
import importlib.util
import ipaddress
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-server-is-node-ip"


def table(name):
    lines = (PACKET / name).read_text(encoding="utf-8").splitlines()
    header = lines[0].split("\t")
    return [dict(zip(header, line.split("\t"))) for line in lines[1:]]


def load_verifier():
    spec = importlib.util.spec_from_file_location("server_is_node_ip_verify", PACKET / "verify.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ServerIsNodeIp(unittest.TestCase):
    def test_verify_reproduces_retained_tables(self):
        done = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertTrue(done.stdout.rstrip().endswith("PASS"), done.stdout)

    def test_answer_is_any_value_equal_to_the_peer(self):
        rows = table("vectors.tsv")
        self.assertEqual(len(rows), 206)
        for r in rows:
            values = [] if r["live"] == "-" else [item.split(":")[1] for item in r["live"].split(",")]
            self.assertEqual(r["al"] == "1", ipaddress.IPv4Address(r["query"]) in map(ipaddress.IPv4Address, values), r)

    def test_key_does_not_gate_a_hit(self):
        rows = table("vectors.tsv")
        keys = {item.split(":")[0] for r in rows if r["al"] == "1" for item in r["live"].split(",")
                if item.split(":")[1] == r["query"]}
        self.assertLessEqual({"00" * 20, bytes(range(20)).hex(), "ff" * 19 + "00"}, keys)
        facts = (PACKET / "facts.tsv").read_text(encoding="utf-8").splitlines()
        reads = next(line for line in facts if line.startswith("census\tscan_entry_reads\t")).split("\t")[2]
        self.assertEqual([item.split(":", 1)[1] for item in reads.split(" | ")],
                         ["cmp dword ptr [rdx], ebp", "cmp dword ptr [rcx + 0x14], ebp"] * 2)

    def test_every_bit_is_compared(self):
        rows = [r for r in table("vectors.tsv") if r["case"].endswith("_single_bit_neighbours")]
        self.assertEqual(len(rows), 4)
        for r in rows:
            query = int(ipaddress.IPv4Address(r["query"]))
            values = [int(ipaddress.IPv4Address(item.split(":")[1])) for item in r["live"].split(",")]
            self.assertEqual(values, [query ^ (1 << k) for k in range(32)])
            self.assertEqual(r["al"], "0")

    def test_both_timing_paths_agree(self):
        rows = table("vectors.tsv")
        a = {r["case"]: r for r in rows if r["path"] == "A" and r["lock_in"] == "0x0" and r["obj_718"] == "0"}
        b = {r["case"]: r for r in rows if r["path"] == "B" and r["obj_118"] == "0"}
        self.assertEqual(sorted(a), sorted(b))
        for name in a:
            self.assertEqual((a[name]["al"], a[name]["lock_out"]), (b[name]["al"], b[name]["lock_out"]), name)

    def test_route_rows(self):
        facts = (PACKET / "facts.tsv").read_text(encoding="utf-8").splitlines()
        route = {line.split("\t")[1]: line for line in facts if line.startswith("route\t")}
        self.assertTrue(route["block_on_taken"].endswith("\tshaper_A"))
        self.assertIn("\tmode 1\t", route["run-validator"])
        self.assertTrue(route["run-validator"].endswith("bind5,bind2,bind3,server_obj_c0,alloc_0x9a0,server_vtable,spawn"))
        self.assertIn("\tmode 2\t", route["run-non-validator"])
        self.assertTrue(route["run-non-validator"].endswith("\tcall_0x2af45f0"))
        self.assertTrue(route["other_executor_entries_reaching_a_poller"].endswith("\tnone"))

    def test_controls_bite(self):
        for line in (PACKET / "controls.tsv").read_text(encoding="utf-8").splitlines():
            self.assertIn("\tchanged ", line)
        log = (PACKET / "rust-controls.log").read_text(encoding="utf-8").splitlines()
        self.assertTrue(log[0].startswith("baseline\tpass\t"))
        self.assertEqual([line.split("\t")[1] for line in log[1:]], ["killed"] * 78)

    def test_xadd_site_refuses_other_bytes(self):
        module = load_verifier()
        img = module.x.Image((ROOT / "artifacts/node/115/hl-node").read_bytes())
        case = dict(next(c for n, c in module.cases() if n == "ring_one_hit"))
        with self.assertRaises(module.Mismatch):
            module.Run(module.x.Machine(img, {0x4FC5266: 0x90}), case).go()
        self.assertEqual(module.Run(module.x.Machine(img), case).go(), (1, 0))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-server-is-node-ip/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'controls.tsv', 'facts.tsv', 'rust-controls-164-rows.log', 'rust-controls-184-rows.log', 'rust-controls-202-rows.log', 'rust-controls-58-rows.log', 'rust-controls-94-rows.log', 'rust-controls-original-rows.log', 'rust-controls.log', 'rust_controls.py', 'vectors.tsv', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
