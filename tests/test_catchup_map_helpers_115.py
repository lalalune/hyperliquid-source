# SPDX-License-Identifier: MIT
"""Keep identity of the raw and linked map functions and their indirect calls."""

from copy import deepcopy
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3923-catchup-map-helpers"
sys.path.insert(0, str(PACKET))
import verify_maps as check  # noqa: E402


class HistoryMaps(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads((PACKET / "compiler.json").read_bytes())
        cls.target = check.elf.Target()
        cls.native = check.unwind.Image(cls.target.data, check.unwind.TARGET_NAMES)

    def test_packet(self):
        sections = ["README.md", "build_maps.py", "compiler.json", "map_users.rs", "offline.log",
                    "verify_maps.py", "../../../tests/test_catchup_map_helpers_115.py"]
        manifest = "".join(
            hashlib.sha256((PACKET / name).read_bytes()).hexdigest() + "  " + name + "\n"
            for name in sorted(sections)
        )
        self.assertEqual((PACKET / "MANIFEST.sha256").read_bytes(), manifest.encode())

    def test_all_records(self):
        seen = check.audit(self.data, self.target, self.native)
        self.assertEqual(len(seen), 14)
        check.negative_checks(self.data, self.target, self.native)

    def test_changed_slot(self):
        # The corresponding raw and linked helpers have the same lengths.
        # A swapped binding would survive an instruction-only comparison.
        for role in ("sort", "grow"):
            left, right = check.LINKS[role][2]
            address = self.target.relative[right]
            self.assertNotEqual(address, self.target.relative[left])
            with self.subTest(role=role), patch.dict(self.target.relative, {left: address}):
                with self.assertRaisesRegex(ValueError, "map child"):
                    check.audit(self.data, self.target, self.native)

    def test_changed_frame(self):
        changed = deepcopy(self.data)
        frame = changed["records"]["linked.collect"]["frame"]
        frame["sites"].pop()
        with self.assertRaisesRegex(ValueError, "full unwind"):
            check.audit(changed, self.target, self.native)

    def test_wrong_location_and_missing_field(self):
        for where in ("raw.queue", "linked.bulk"):
            edited = deepcopy(self.data)
            fields = edited["records"][where]["fields"]
            location = next(row[-1] for row in fields if row[-1] and "location" in row[-1])
            location["location"][2] += 1
            with self.subTest(function=where):
                with self.assertRaisesRegex(ValueError, "source coordinates"):
                    check.audit(edited, self.target, self.native)
                fields.pop()
                with self.assertRaisesRegex(ValueError, "complete field list"):
                    check.audit(edited, self.target, self.native)


if __name__ == "__main__":
    unittest.main()
