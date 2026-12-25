"""RE-001 (#3906): offline checks of packets migrated from #11149 on node #115."""
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import SHA256, load_image
from byte_progress import compare, load_registry

ITEMS = "research/work-items/RE-001-node115-foundation-"
EXPECTED = {
    "stream-period": [(0x14C4770, 0x14C48CD, 289)],
    "wallet-result": [(0x1588750, 0x1588946, 454)],
    "registration-retry": [(0x1501360, 0x15016F0, 808), (0x1560AB0, 0x1560E2F, 707),
                           (0x1564620, 0x1564865, 541)],
    "curl": [(0x15354F0, 0x1535927, 939), (0x4E4BDB0, 0x4E4C1E7, 939),
             (0x1535930, 0x1535D4D, 913), (0x4E4C1F0, 0x4E4C60D, 913),
             (0x15393C0, 0x153943C, 108), (0x4E51A20, 0x4E51A9C, 108)],
    "curl-wait": [(0x1535D50, 0x1535E50, 208)],
    "curl-output": [(0x1535E50, 0x1535F10, 152), (0x1561BB0, 0x1561F02, 758),
                    (0x15380C0, 0x1538154, 128)],
    "sleep-retry": [(0x1561970, 0x1561BA2, 486)],
    "lazy-scope": [(0x154C2C0, 0x154C4D9, 434), (0x154C4E0, 0x154C6F9, 434)],
    "lazy-count": [(0x154C0C0, 0x154C2B5, 410)],
    "critical-operation": [(0x1544990, 0x1544AF2, 322)],
    "supervision": [(0x15D60B0, 0x15D622A, 318), (0x15D63C0, 0x15D6729, 742)],
    "production": [(0x1534ED0, 0x1534FEB, 223)],
}


def windows():
    return [(name, *row) for name, rows in EXPECTED.items() for row in rows]


def packet(name):
    base = ROOT / (ITEMS + name)
    doc = json.loads((base / "records.json").read_text())
    return base, doc, bytes.fromhex((base / "rebuilt.hex").read_text())


class FoundationMigration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()

    def target(self, start, end):
        text = self.image.named[".text"]
        at = text["offset"] + start - text["address"]
        return bytes(self.image.blob[at:at + end - start])

    def test_bodies_match_outside_compiler_relocations(self):
        for name, start, end, plain in windows():
            _, doc, code = packet(name)
            self.assertEqual(doc["target_sha256"], SHA256)
            row, = [r for r in doc["records"] if r["start"] == start]
            self.assertEqual(row["end"], end)
            self.assertEqual(self.image.exact_fde(start), (start, end))
            body = code[row["source_offset"]:row["source_offset"] + end - start]
            linked = self.target(start, end)
            result = compare(body, linked, row["relocations"])
            self.assertTrue(result["relocation_qualified"])
            self.assertEqual(result["equal_non_relocation_bytes"], plain)
            # Corruption and a dropped mask must both be visible.
            masked = {r["offset"] + i for r in row["relocations"] for i in range(4)}
            probes = sorted(set(range(end - start)) - masked)[::17]
            # In registration-retry, TPOFF32 validation rejects a damaged
            # cmp fs:[disp32] or mov fs:[0] + lea before comparing other bytes.
            tls_errors = {}
            if start == 0x1501360:
                fields = [(start + r["offset"], r["tls_offset"], r["addend"])
                          for r in row["relocations"] if r["kind"] == 23]
                self.assertEqual(fields, [(0x1501372, -1192, 8), (0x1501389, -1192, 0),
                                          (0x150168A, -1192, 0)])
                for first, disp in ((0x150136E, 0x1501372), (0x150137D, 0x1501389),
                                    (0x150167E, 0x150168A)):
                    for at in range(first - start, disp - start):
                        tls_errors[at] = "^Unexpected TPOFF32 instruction$"
                    for at in range(disp - start, disp - start + 4):
                        tls_errors[at] = "^Invalid TPOFF32 displacement$"
            for at in sorted(set(probes).union(tls_errors)):
                bad = bytearray(linked)
                bad[at] ^= 1
                if at in tls_errors:
                    with self.assertRaisesRegex(ValueError, tls_errors[at]):
                        compare(body, bytes(bad), row["relocations"])
                else:
                    self.assertFalse(compare(body, bytes(bad), row["relocations"])["relocation_qualified"])
            for i in range(len(row["relocations"])):
                fewer = row["relocations"][:i] + row["relocations"][i + 1:]
                self.assertFalse(compare(body, linked, fewer)["relocation_qualified"])

    def test_registered_windows_use_these_bodies(self):
        registry = load_registry(ROOT)
        rows = {w["start"]: w for w in registry["windows"]}
        for name, start, end, _ in windows():
            base, doc, _ = packet(name)
            window = rows[start]
            row, = [r for r in doc["records"] if r["start"] == start]
            self.assertEqual((window["end"], window["component"]), (end, "foundation"))
            self.assertNotIn("dependency", window)
            orig = window
            while isinstance(orig.get("prior_candidate"), dict) and name not in str(orig.get("evidence", "")):
                orig = orig["prior_candidate"]
            self.assertEqual(orig["source"]["body_sha256"], row["source_body_sha256"])
            for file in ("records.json", "rebuilt.hex"):
                self.assertEqual(registry["evidence_sha256"][f"{ITEMS}{name}/{file}"],
                                 hashlib.sha256((base / file).read_bytes()).hexdigest())

    def test_build_uses_the_verified_profile(self):
        for name, file in (("stream-period", "build.sh"), ("wallet-result", "Cargo.toml"),
                           ("registration-retry", "build.sh"), ("registration-retry", "Cargo.toml"),
                           ("curl", "build.sh"), ("curl-wait", "build.sh"),
                           ("curl-output", "build.sh"), ("sleep-retry", "build.sh"),
                           ("lazy-admission", "build.sh"), ("lazy-scope", "build.sh"),
                           ("lazy-count", "build.sh"), ("critical-operation", "build.sh"),
                           ("supervision", "build.sh"), ("production", "build.sh")):
            text = (ROOT / (ITEMS + name) / file).read_text()
            self.assertIn("2021", text)
            self.assertNotIn("libnode115_base-*", text)
            for forbidden in ("2024", "passes=", "llvm-args"):
                self.assertNotIn(forbidden, text)

    def test_tracked_lock_records_stay_trivially_copyable(self):
        # A derive on a generic record turns the memcpy in 0x15d3400 into a loop.
        source = (ROOT / "src/node115-base/src/lock_id.rs").read_text()
        tracked = source.split("pub mod diagnostic {")[0]
        for name in ("LockLocation", "LockOrderingViolation"):
            self.assertIn("#[derive(Clone, Copy", tracked.split(f"pub struct {name} {{")[0][-70:])


if __name__ == "__main__":
    unittest.main()
