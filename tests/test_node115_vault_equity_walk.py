"""Replay node #115 vault equity rows, and show that wrong child walks fail them."""
import hashlib
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-vault-equity-walk"
PARENT_PACKET = ROOT / "research/work-items/RE-010-i3925-vaults-parent-equity"
WALK = "for &child in child_vaults {"
WRONG = [
    # Count distinct children only and skip the parent, as proposed in #11178.
    (WALK, "let mut seen = std::collections::BTreeSet::from([vault]);\n"
     "        for &child in child_vaults.iter().filter(|child| seen.insert(**child)) {"),
    (WALK, "for &child in child_vaults.iter().filter(|child| **child != vault) {"),
    (WALK, "for &child in child_vaults.iter().rev() {"),
    ("    if vault_tag == 2 {\n        for &child", "    if vault_tag >= 2 {\n        for &child"),
    ("sat_add_i64(total, equity_of(child))", "total.overflowing_add(equity_of(child))"),
]


def path_dependencies(crate):
    """Top-level src/ crates reached from crate through any path = "..." in its manifests, transitively."""
    src = (ROOT / "src").resolve()
    found, todo = {}, [crate.resolve()]
    while todo:
        current = todo.pop()
        for manifest in current.rglob("Cargo.toml"):
            if "target" in manifest.relative_to(current).parts:
                continue
            for rel in re.findall(r"path\s*=\s*\"([^\"]+)\"", manifest.read_text()):
                dest = (manifest.parent / rel).resolve()
                if src not in dest.parents:
                    continue
                top = src / dest.relative_to(src).parts[0]
                if top != crate.resolve() and top not in found and top.is_dir():
                    found[top] = None
                    todo.append(top)
    return list(found)


def cargo_test(root):
    return subprocess.run(
        ["cargo", "+1.95.0", "test", "--offline", "--locked", "--test", "equity_walk_115",
         "--manifest-path", str(root / "src/vaults/Cargo.toml")],
        env=dict(os.environ, CARGO_TARGET_DIR=str(root / "target")), capture_output=True, text=True)


def manifest_entries(text, external=frozenset()):
    """Parse MANIFEST.sha256 lines into {name: digest}, refusing a
    duplicate name, a malformed line, or a name escaping the packet
    other than an explicitly pinned external entry."""
    entries = {}
    for line in text.splitlines():
        if not line.strip() or line.strip().startswith("#"):
            continue
        digest, sep, name = line.partition("  ")
        if not sep or len(digest) != 64 or not name:
            raise ValueError(f"malformed MANIFEST line: {line!r}")
        if (name.startswith("/") or ".." in name.split("/")) and name not in external:
            raise ValueError(f"MANIFEST name escapes the packet: {name!r}")
        if name in entries:
            raise ValueError(f"duplicate MANIFEST entry: {name!r}")
        entries[name] = digest
    return entries


class VaultEquityWalk(unittest.TestCase):
    def test_rows_rederive_from_target(self):
        run = subprocess.run([sys.executable, str(PACKET / "verify.py")], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)

    @unittest.skipUnless(shutil.which("cargo"), "cargo is not installed")
    def test_source_matches_and_wrong_walks_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ignore = shutil.ignore_patterns("target")
            shutil.copytree(ROOT / "src/vaults", root / "src/vaults", ignore=ignore)
            for crate in path_dependencies(ROOT / "src/vaults"):
                shutil.copytree(crate, root / "src" / crate.name, ignore=ignore)
            lifecycle = root / "src/vaults/src/lifecycle.rs"
            source = lifecycle.read_text()
            run = cargo_test(root)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            for old, new in WRONG:
                with self.subTest(new=new):
                    self.assertEqual(source.count(old), 1)
                    lifecycle.write_text(source.replace(old, new))
                    run = cargo_test(root)
                    self.assertNotEqual(run.returncode, 0)
                    self.assertIn("test result: FAILED. 0 passed; 1 failed", run.stdout, run.stderr)

    def test_parent_equity_packet_manifest(self):
        external = {'../../../src/hl-node/tests/data/vault_parent_equity_115.tsv'}
        entries = manifest_entries((PARENT_PACKET / "MANIFEST.sha256").read_text(encoding="utf-8"), external)
        files = {p.relative_to(PARENT_PACKET).as_posix() for p in PARENT_PACKET.rglob("*")
                 if p.is_file() and p.name != "MANIFEST.sha256"
                 and "__pycache__" not in p.parts}
        self.assertEqual(set(entries) - external, files)
        self.assertEqual(set(entries) & external, external)
        for name, digest in entries.items():
            self.assertEqual(hashlib.sha256((PARENT_PACKET / name).resolve().read_bytes()).hexdigest(), digest, name)


if __name__ == "__main__":
    unittest.main()
