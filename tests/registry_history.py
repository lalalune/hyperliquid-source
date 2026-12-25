"""Find the row a packet registered when a later packet has since replaced it."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import packet_files  # noqa: E402


def packet_row(case, window, packet, *, history=False):
    """The row whose evidence lies in `packet`, without its own history unless asked for.

    A row may only be passed over if it keeps the older row for the same function
    and equals every #115 byte. A row that still excludes relocation fields is
    compared again, and must do no worse than the row it replaced.
    """
    prefix = f"research/work-items/{packet}/"
    row = window
    while not row["evidence"].startswith(prefix):
        case.assertNotIn("comparison_mode", row)
        case.assertIn("prior_candidate", row, f"{row['id']}: no row from {packet}")
        if row.get("relocations") is not None:
            row = packet_files.previous(row)
            continue
        case.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"], row["id"])
        prior = row["prior_candidate"]
        for key in ("start", "end", "target_body_sha256"):
            case.assertEqual(prior[key], row[key], key)
        row = prior
    if history:
        return row
    return {key: value for key, value in row.items() if key != "prior_candidate"}


def renamed_row(case, window, packet):
    """Like packet_row, for a packet whose rows were replaced under another id.

    Every row passed over must match #115 completely outside its relocation fields.
    """
    row = window
    while not row["evidence"].startswith(f"research/work-items/{packet}/"):
        case.assertTrue(packet_files.measure(row)["relocation_qualified"], row["id"])
        case.assertIn("prior_candidate", row, f"{row['id']}: no row from {packet}")
        for key in ("target", "start", "end", "target_body_sha256"):
            case.assertEqual(row["prior_candidate"][key], row[key], key)
        row = row["prior_candidate"]
    return row
