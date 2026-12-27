from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
WORK = ROOT / "research/work-items/RE-002-i11387-crate-version-table"


class I11387CrateVersionTableTest(unittest.TestCase):
    def test_verify_and_controls(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(WORK / "verify.py")],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("PASS a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", proc.stdout)
        self.assertIn("REJECTED hyper 0x2e2f00c flipped from ChunkedState::Size(1) to Start(0)", proc.stdout)
        self.assertIn("REJECTED want 0x5d0df80 flipped byte in Giver::poll_want", proc.stdout)
        self.assertIn("REJECTED k256 0x64f3cd8 flipped byte in GEN_LOOKUP_TABLE", proc.stdout)
        self.assertIn("REJECTED icu_normalizer_data 0x62b2ac flipped byte in uts46d_v1[0]", proc.stdout)
        self.assertIn("REJECTED alloy-consensus 0x22df45e flipped byte in fallback UnexpectedType(0)", proc.stdout)
        self.assertIn("REJECTED alloy-sol-types 0x3897358 flipped byte in 3-topic jne check", proc.stdout)
        self.assertIn("REJECTED futures-core 0x14fbd14 flipped byte in AtomicWaker::wake lock andq $-3", proc.stdout)
        self.assertIn("REJECTED serde_path_to_error 0x5c5f130 flipped byte in Segment::fmt", proc.stdout)
        self.assertIn("REJECTED httparse 0x2e5725e flipped byte in avx2->sse42 tail-call", proc.stdout)
        self.assertIn("REJECTED mio 0x5ceedd0 flipped byte in epoll_wait i32::MAX clamp", proc.stdout)
        self.assertIn("REJECTED alloy-trie 0x14248a1 flipped RlpNode size 0x22 -> 0x24", proc.stdout)
        self.assertIn("REJECTED lru 0x24a614e flipped call to hashbrown-0.16.1", proc.stdout)
        self.assertIn("REJECTED jsonrpsee-core 0x2e38876 flipped prepare_error call to InvalidRequest", proc.stdout)
        self.assertIn("REJECTED ethers-core 0x16a2462 flipped assert_eq!(pubkey.len(), 64) lea", proc.stdout)
        self.assertIn("REJECTED anyhow 0x1456899 flipped ErrorVTable object_backtrace offset 0x28 -> 0x30", proc.stdout)
        self.assertIn("REJECTED serde_json 0x158f635 flipped quote check in next_key_seed", proc.stdout)
        self.assertIn("REJECTED alloy-primitives 0x3efa2fe flipped unbounded alloc mov %r15,%rdi", proc.stdout)
        self.assertIn("REJECTED alloy-primitives 0x144c50a flipped B256 quicksort mov $0x20,%edx", proc.stdout)
        self.assertIn("131/131 directories", proc.stdout)

    def test_table_invariants_and_manifest(self):
        table = json.loads((WORK / "table.json").read_text())
        self.assertEqual(table["directories"], 131)
        self.assertEqual(table["summary"]["unknown"], 0)
        self.assertEqual(table["summary"]["exact"], 111)
        self.assertEqual(table["summary"]["range"], 20)
        self.assertGreaterEqual(table["summary"]["total_published_releases_scored"], 7269)

        by_dir = {r["directory"]: r for r in table["rows"]}
        # Spot-check key binary-proven exact versions and fork separation
        self.assertEqual(by_dir["hyper"]["versions"], ["0.14.29"])
        self.assertEqual(by_dir["ark-bn254"]["versions"], ["0.5.0"])
        self.assertEqual(by_dir["ark-ec"]["versions"], ["0.5.0"])
        self.assertEqual(by_dir["itoa"]["versions"], ["1.0.11"])
        for revm_crate in (
            "revm-bytecode",
            "revm-context",
            "revm-context-interface",
            "revm-handler",
            "revm-inspector",
            "revm-interpreter",
            "revm-state",
        ):
            self.assertEqual(by_dir[revm_crate]["versions"], ["41.0.0"], revm_crate)
        self.assertNotIn("1.0.149", by_dir["serde_json"]["versions"])
        self.assertEqual(by_dir["sec1"]["versions"], ["0.7.3"])
        self.assertEqual(by_dir["primitive-types"]["versions"], ["0.12.1", "0.12.2"])
        self.assertEqual(by_dir["want"]["versions"], ["0.3.1"])
        self.assertIn("precomputed-tables", by_dir["k256"]["features"]["evidenced"])
        self.assertEqual(by_dir["icu_normalizer"]["versions"], ["1.5.0"])
        self.assertEqual(by_dir["icu_collections"]["versions"], ["1.5.0"])
        self.assertEqual(by_dir["alloy-consensus"]["versions"], ["2.3.0"])
        self.assertNotIn("2.2.0", by_dir["alloy-eips"]["versions"])
        self.assertEqual(by_dir["smallvec"]["versions"], ["1.13.2"])
        self.assertEqual(by_dir["iana-time-zone"]["versions"], ["0.1.60"])
        self.assertEqual(by_dir["openssl"]["versions"], ["0.10.72"])
        self.assertEqual(by_dir["tokio"]["versions"], ["1.53.1"])
        self.assertEqual(by_dir["alloy-sol-types"]["versions"], ["1.6.1"])
        self.assertNotIn("1.6.0", by_dir["alloy-primitives"]["versions"])
        self.assertEqual(by_dir["alloy-primitives"]["versions"], ["1.6.1"])
        self.assertEqual(by_dir["futures-core"]["versions"], ["0.3.31"])
        self.assertEqual(by_dir["serde_path_to_error"]["versions"], ["0.1.16"])
        self.assertEqual(by_dir["httparse"]["versions"], ["1.9.4"])
        self.assertEqual(by_dir["mio"]["versions"], ["1.2.2"])
        self.assertEqual(by_dir["alloy-trie"]["versions"], ["0.9.5", "0.9.6", "0.9.7", "0.9.8"])
        self.assertEqual(by_dir["lru"]["versions"], ["0.16.2", "0.16.3", "0.16.4"])
        self.assertEqual(by_dir["jsonrpsee-core"]["versions"], ["0.26.0"])
        for crate, version in (("jsonrpsee-types", "0.26.0"), ("memchr", "2.7.4"), ("serde_json", "1.0.151"), ("futures-util", "0.3.31"),
                               ("crossbeam-epoch", "0.9.20"), ("httpdate", "1.0.3"), ("zmij", "1.0.23")):
            self.assertEqual(by_dir[crate]["versions"], [version], crate)
        self.assertEqual(by_dir["ethers-core"]["versions"], ["2.0.14"])
        self.assertEqual(by_dir["anyhow"]["versions"], ["1.0.86"])
        for ind_dir in ("secp256k1", "primitive-types", "sha2", "alloy-trie", "lru", "arc-swap", "alloy-eips", "const-oid", "alloy-evm", "arrayvec", "alloy-rpc-types-eth", "axum-extra"):
            self.assertEqual(by_dir[ind_dir]["range_resolution"]["classification"], "proven_indistinguishable_on_linux_x86_64", ind_dir)
        self.assertEqual(table["summary"]["range_proven_indistinguishable"], 20)
        self.assertEqual(table["summary"]["range_open_code_diff"], 0)
        # h2 and serde_json declare the witnessed module with and without the feature.
        self.assertEqual(by_dir["h2"]["features"]["evidenced"], [])
        self.assertEqual(list(by_dir["h2"]["features"]["withdrawn"]), ["unstable"])
        self.assertEqual(by_dir["serde_json"]["features"]["evidenced"], [])
        self.assertEqual(table["summary"]["with_evidenced_features"], 18)
        self.assertIn("net", by_dir["tokio"]["features"]["evidenced"])
        self.assertEqual(by_dir["tokio"]["features"]["closure"], "typeid_proven")
        self.assertEqual(by_dir["lru"]["features"]["closure"], "unrecovered")
        self.assertEqual(table["summary"]["with_typeid_proven_build"], 58)
        self.assertEqual(
            table["private_forks_separation"]["hyper_private_fork"]["upstream_base"],
            "0.14.16",
        )

        # Verify MANIFEST.sha256
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (WORK / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'check_lock.py', 'lock-check-hl-node.log', 'offline.log', 'published.json', 'published.log', 'published.py', 'tab_probe.log', 'tab_probe.py', 'table.json', 'verify.py'})
        for line in (WORK / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            digest, fname = line.split("  ", 1)
            self.assertEqual(sha256((WORK / fname).read_bytes()).hexdigest(), digest, fname)


if __name__ == "__main__":
    unittest.main()
