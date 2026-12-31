"""Find the row a packet registered when a later packet has since replaced it."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import packet_files  # noqa: E402


def _prior(row):
    """The row `row` replaced, with the fields a partial prior omits kept.

    Some packets keep only the fields that changed in prior_candidate
    (evidence/relocations/source, say); the rest of the replaced row is
    `row` itself, as ReplacedRows.chain reconstructs it.  Without this a
    partial prior has no id/start/end, so packet_row and renamed_row fail
    on every such row instead of stepping back to the packet's row.
    """
    prior = packet_files.replaced(row)
    kept = {key: value for key, value in row.items() if key != "prior_candidate"}
    if prior.get("component", row.get("component")) != row.get("component"):
        kept.pop("dependency", None)  # the tag belongs to the new owner
    return {**kept, **prior}


def _prefix(packet):
    if type(packet) is not str or not packet or packet in (".", "..") or "/" in packet or "\\" in packet:
        raise AssertionError(f"packet must be one path segment: {packet!r}")
    return f"research/work-items/{packet}/"


def packet_row(case, window, packet, *, history=False):
    """The row whose evidence lies in `packet`, without its own history unless asked for.

    A row may only be passed over if it keeps the older row for the same function
    and equals every #115 byte. A row that still excludes relocation fields is
    compared again, and must do no worse than the row it replaced.
    """
    prefix = _prefix(packet)
    row = window
    while not row["evidence"].startswith(prefix):
        case.assertNotIn("comparison_mode", row)
        case.assertIn("prior_candidate", row, f"{row['id']}: no row from {packet}")
        if row.get("relocations") is not None:
            row = packet_files.previous({**row, "prior_candidate": _prior(row)})
            continue
        case.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"], row["id"])
        prior = _prior(row)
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
    prefix = _prefix(packet)
    while not row["evidence"].startswith(prefix):
        case.assertTrue(packet_files.measure(row)["relocation_qualified"], row["id"])
        case.assertIn("prior_candidate", row, f"{row['id']}: no row from {packet}")
        prior = _prior(row)
        for key in ("target", "start", "end", "target_body_sha256"):
            case.assertEqual(prior[key], row[key], key)
        row = prior
    return row
