import json
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re010_fee_trial_115 as r  # noqa: E402


def packet(ordinal):
    def rows_for(name):
        header = r._PACKET_HEADERS[name]
        if name in ("functions.tsv", "bodies.tsv"):
            names = [role for role, _ in r.FUNCTIONS]
        elif name == "windows.tsv":
            names = [name_ for name_, _, _ in r.WINDOWS]
        elif name == "branches.tsv":
            names = [name_ for name_, _ in r.BRANCHES]
        elif name == "calls.tsv":
            names = ([name_ for name_, _ in r.DIRECT_CALLS]
                      + [name_ for name_, _ in r.RIP_CALLS])
        else:
            names = []
        rows = [header]
        for name_ in names:
            row = [""] * len(header)
            row[0] = name_
            if name in ("windows.tsv", "calls.tsv"):
                row[1] = "selected"
            rows.append(row)
        return rows

    files = {name: r.tsv(rows_for(name)) for name in r._PACKET_HEADERS}
    summary = {
        "schema": "re010-start-fee-trial-115/v1",
        "binary_sha256": r.DIGEST,
        "coordinate_system": "linked ELF VA and zero-based file offset",
        "action_type": "StartFeeTrialAction",
        "scope": ("selected static paths; no target execution, full CFG, "
                  "Rust implementation or equivalence"),
        "internal_tag": "0x64", "execute_bias": "0x5a", "ordinal": ordinal,
        "selected_fdes": len(r.FUNCTIONS),
        "contextual_functions_enrolled_as_selected": 0,
        "selected_windows": len(r.WINDOWS), "context_windows": 0,
        "selected_branch_sites": len(r.BRANCHES),
        "selected_call_edges": len(r.DIRECT_CALLS) + len(r.RIP_CALLS),
        "context_call_edges": 0, "table_entries": 0, "field_descriptors": 0,
        "record_store_sites": 0, "record_source_sites": 0,
        "context_state_copy_sites": 0, "imported_symbol_sites": 0,
    }
    files["summary.json"] = (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode()
    return files


class OrdinalTest(unittest.TestCase):
    def test_ordinal_is_recomputed_from_tag_and_bias(self):
        # 0x64 - 0x5a == 10; a tampered ordinal must be refused, as every
        # other summary count is recomputed from the packet rows.
        self.assertEqual(r._validate_packet(packet(10))["ordinal"], 10)
        with self.assertRaises(ValueError):
            r._validate_packet(packet(999))


if __name__ == "__main__":
    unittest.main()
