import hashlib
import importlib.util
import os
from pathlib import Path, PurePosixPath
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-release-source-license-bom'


def _load_audit():
    spec = importlib.util.spec_from_file_location('i8595_sbom_audit', PACKET_DIR / 'audit.py')
    module = importlib.util.module_from_spec(spec)
    prev_dont_write = sys.dont_write_bytecode
    sys.dont_write_bytecode = True
    try:
        spec.loader.exec_module(module)
    finally:
        sys.dont_write_bytecode = prev_dont_write
    return module


audit = _load_audit()


def _manifest_rows(manifest):
    rows = []
    for line in manifest.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        parts = stripped.split("  ", 1)
        if len(parts) != 2:
            rows.append((None, stripped))
        else:
            rows.append((parts[0], parts[1]))
    return rows


def _validate_manifest_entry_name(packet_root, name):
    if not name or chr(92) in name or chr(0) in name:
        return None, f"invalid manifest path: {name}"
    posix = PurePosixPath(name)
    if posix.is_absolute() or (len(name) >= 2 and name[1] == ":"):
        return None, f"absolute manifest path not allowed: {name}"
    if any(part in ("", ".", "..") for part in posix.parts):
        return None, f"path traversal not allowed in manifest: {name}"
    cur = packet_root
    for part in posix.parts:
        cur = cur / part
        if cur.is_symlink():
            return None, f"symlink not allowed in manifest path: {name}"
    resolved = cur.resolve()
    try:
        resolved.relative_to(packet_root)
    except ValueError:
        return None, f"manifest path escapes packet directory: {name}"
    return resolved, None


def check_packet_manifest(packet_dir):
    """Return the ways packet_dir MANIFEST.sha256 fails to pin the packet.

    The manifest must pin every other packet file recursively and exactly once
    using relative POSIX paths: the sorted entry-name list, duplicates preserved,
    must equal the sorted list of regular files under packet_dir (excluding
    top-level MANIFEST.sha256). Symlinks and path-traversal entries are rejected,
    and each entry digest must match the file it names.
    """
    manifest = packet_dir / "MANIFEST.sha256"
    if manifest.is_symlink():
        return [f"symlink not allowed for manifest: {manifest.name}"]
    if not manifest.is_file():
        return [f"missing {manifest}"]
    packet_root = packet_dir.resolve()
    rows = _manifest_rows(manifest)
    problems = []
    names = []
    for want, name in rows:
        if want is None:
            problems.append(f"malformed manifest line: {name}")
            continue
        names.append(name)
    expected = []
    for dirpath, dirnames, filenames in os.walk(packet_dir, followlinks=False):
        base = Path(dirpath)
        for dname in sorted(dirnames):
            dpath = base / dname
            if dpath.is_symlink():
                rel = dpath.relative_to(packet_dir).as_posix()
                problems.append(f"symlink not allowed in packet: {rel}")
        dirnames[:] = sorted(d for d in dirnames if not (base / d).is_symlink())
        for fname in sorted(filenames):
            fpath = base / fname
            rel = fpath.relative_to(packet_dir).as_posix()
            if fpath.is_symlink():
                problems.append(f"symlink not allowed in packet: {rel}")
                continue
            if rel == manifest.name:
                continue
            if fpath.is_file():
                expected.append(rel)
    expected.sort()
    if sorted(names) != expected:
        problems.append(
            f"manifest entries {sorted(names)} do not pin packet files "
            f"{expected} exactly once each")
    for want, name in rows:
        if want is None:
            continue
        target, err = _validate_manifest_entry_name(packet_root, name)
        if err is not None:
            problems.append(err)
            continue
        if not target.is_file():
            problems.append(f"missing {name}")
        elif hashlib.sha256(target.read_bytes()).hexdigest() != want:
            problems.append(f"digest mismatch for {name}")
    return problems

class TestAuditI8595SourceLicenseBom115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        self.assertEqual(check_packet_manifest(PACKET_DIR), [])

    def test_live_sbom_invariants_and_monotonic_baseline(self):
        snapshot = audit.load_json(PACKET_DIR / 'bom.json')
        live = audit.build_bom(REPO_ROOT)
        audit.assert_bom_invariants(snapshot)
        audit.assert_bom_invariants(live)
        audit.assert_monotonic_against_snapshot(live, snapshot)
        self.assertEqual(live['target']['sha256'], audit.TARGET_SHA256)
        self.assertEqual(live['ownership_reconciliation']['unlisted_src_dirs'], [])
        self.assertEqual(live['hl_node_workspace']['lock_external_sources'], [])
        self.assertEqual(live['manifest_inventory']['first_party_lock_external_sources'], [])
        self.assertEqual(
            live['manifest_inventory']['first_party_missing_explicit_license'], [])
        self.assertEqual(live['proprietary_isolation']['prod_include_bytes_or_str'], [])
        self.assertEqual(live['proprietary_isolation']['prod_artifact_binary_refs'], [])

    def test_only_gated_modules_count_as_tests(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            (root / 'admission').mkdir()
            vectors = root / 'admission/vectors.rs'
            vectors.write_text('')
            for text, expected in (('#[cfg(test)]\nmod vectors;', True), ('mod vectors;', False),
                                   ('#[cfg(test)]\nmod other;\nmod vectors;', False), ('', False)):
                (root / 'admission.rs').write_text(text)
                self.assertEqual(audit.test_only_module(vectors), expected, text)
            (root / 'admission/vectors').mkdir()
            nested = root / 'admission/vectors/cases.rs'
            nested.write_text('')
            vectors.write_text('mod cases;')
            (root / 'admission.rs').write_text('#[cfg(test)]\nmod vectors;')
            self.assertTrue(audit.test_only_module(nested))
            (root / 'admission.rs').write_text('mod vectors;')
            self.assertFalse(audit.test_only_module(nested))

    def test_negative_corruption_controls_fail_closed(self):
        live = audit.build_bom(REPO_ROOT)
        controls = audit.run_negative_controls(live)
        self.assertEqual(len(controls), 9)


if __name__ == '__main__':
    unittest.main()
