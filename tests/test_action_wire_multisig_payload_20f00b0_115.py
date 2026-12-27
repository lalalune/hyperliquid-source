"""RE-010 #3912: offline tests for the matched MultiSigPayload buffered-content reader (0x20f00b0) in node #115."""
import copy
import hashlib
import importlib.util
import re
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-multisig-payload-20f00b0"
SHARD = ROOT / "research/byte-windows/re-010-multisig-payload-20f00b0-115.json"
REGISTRY = ROOT / "research/byte-windows.json"
PROGRESS = ROOT / "research/progress.json"
TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as uc  # noqa: E402
import unwind_registry as ur  # noqa: E402


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def manifest_entries(text):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if name.startswith("/") or ".." in name.split("/"):
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class MultiSigPayload20f00b0Test(unittest.TestCase):
    def test_manifest_complete_and_clean(self):
        entries = manifest_entries((PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"))
        files = {p.relative_to(PACKET).as_posix() for p in PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries), files)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(list(PACKET.rglob("__pycache__")), [], "no __pycache__ allowed inside packet")

    def test_harness_source_hygiene(self) -> None:
        for root_rs in (
            PACKET / "harness/src/lib.rs",
            PACKET / "harness/src/main.rs",
            PACKET / "harness/u/src/lib.rs",
        ):
            self.assertTrue(root_rs.read_text().startswith("#![forbid(unsafe_code)]"), str(root_rs))
        lock_text = (PACKET / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock_text, "Cargo.lock must remain 100% offline/vendored")
        for text_file in (
            PACKET / "README.md",
            PACKET / "offline.log",
            PACKET / "records.json",
            PACKET / "build.sh",
            PACKET / "harness/Cargo.toml",
            PACKET / "harness/Cargo.lock",
            PACKET / "harness/jem/Cargo.toml",
            SHARD,
        ):
            content = text_file.read_text()
            self.assertNotIn("/Users/", content, f"absolute user path leaked in {text_file.name}")

    def test_cross_checkout_comparison(self) -> None:
        spec = importlib.util.spec_from_file_location("multisig_20f00b0", PACKET / "verify.py")
        verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(verifier)
        resolve = verifier.resolved_record
        doc = json.loads((PACKET / "records.json").read_bytes())
        expected = resolve(doc)
        other = copy.deepcopy(doc)
        row = other["records"][0]
        frame = row["unwind"]["frame"]
        code, table = frame["fde_relocations"]
        row["symbol"] = frame["symbol"] = code[2] = row["symbol"][:-17] + "0" * 16 + "E"
        table[2] = "GCC_except_table1234"
        frame["fde"] = frame["fde"][:8] + "fc4c0000" + frame["fde"][16:]
        self.assertEqual(resolve(other), expected)
        table[2] = "unrelated_table"
        with self.assertRaises(ValueError):
            resolve(other)
        table[2] = "GCC_except_table1234"
        code[2] = "wrong_reader"
        with self.assertRaises(ValueError):
            resolve(other)
        code[2] = row["symbol"]
        frame["fde"] = frame["fde"][:8] + "01000000" + frame["fde"][16:]
        with self.assertRaises(ValueError):
            resolve(other)
        frame["fde"] = doc["records"][0]["unwind"]["frame"]["fde"]
        frame["fde"] = frame["fde"][:-2] + "01"
        self.assertNotEqual(resolve(other), expected)
        # Breaking a repeated anonymous reference must survive normalization.
        other = copy.deepcopy(doc)
        fields = other["records"][0]["relocations"]
        names = [r["symbol"] for r in fields]
        alias = next(r for r in fields if "anon." in r["symbol"] and names.count(r["symbol"]) > 1)
        alias["symbol"] = re.sub(r"anon\.[0-9a-f]{32}\.", "anon." + "0" * 32 + ".", alias["symbol"])
        self.assertNotEqual(resolve(other), expected)

    def test_registry_shard_and_gates(self) -> None:
        reg = json.loads(REGISTRY.read_text())
        shard_rel = "research/byte-windows/re-010-multisig-payload-20f00b0-115.json"
        self.assertIn(shard_rel, reg["shards"])
        shard = json.loads(SHARD.read_text())
        self.assertEqual(shard["schema_version"], 1)
        self.assertEqual(len(shard["windows"]), 1)
        win = shard["windows"][0]
        self.assertEqual(win["id"], "node115-i3912-multisig-payload-20f00b0")
        self.assertEqual(win["component"], "action-wire")
        self.assertNotIn("dependency", win)
        self.assertEqual((win["start"], win["end"]), (0x20F00B0, 0x20F128A))
        self.assertEqual(win["source"]["length"], 4570)
        self.assertEqual(win["unwind"]["result"], "equal")
        self.assertEqual(win["unwind"]["record"], "0461f5b59f566021")
        self.assertEqual((win["unwind"]["fde_bytes"], win["unwind"]["lsda_bytes"]), (84, 213))

        pinned = reg["evidence_sha256"]
        for rel in (
            shard_rel,
            "research/work-items/RE-010-node115-multisig-payload-20f00b0/bodies.bin",
            "research/work-items/RE-010-node115-multisig-payload-20f00b0/records.json",
        ):
            self.assertEqual(pinned.get(rel), sha256_file(ROOT / rel), rel)

        progress = json.loads(PROGRESS.read_text())["components"]["action-wire"]
        self.assertFalse(progress["gates"]["identity"], "action-wire.gates.identity must remain false")

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, "node #115 binary not present")
    def test_verify_controls_and_unwind_registry(self) -> None:
        if sha256_file(TARGET) != TARGET_SHA:
            self.skipTest("node #115 binary digest mismatch")
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--controls"],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("non-reloc=4166/4166", proc.stdout)
        self.assertIn("diffs=0", proc.stdout)
        self.assertIn("4166 exhaustive byte flips rejected", proc.stdout)
        self.assertIn("unwind=equal (0461f5b59f566021, FDE=84 B, LSDA=213 B)", proc.stdout)
        self.assertIn("control rejected: historical 70-byte open-reader candidate", proc.stdout)
        self.assertGreaterEqual(proc.stdout.count("control rejected:"), 22)

        win = json.loads(SHARD.read_text())["windows"][0]
        target = uc.Image(TARGET.read_bytes(), uc.TARGET_NAMES)
        self.assertTrue(ur.validate_unwind_record(win["unwind"], win["start"], target))


if __name__ == "__main__":
    unittest.main()
