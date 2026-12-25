"""Find the row a packet registered when a later packet has since replaced it."""


def packet_row(case, window, packet, *, history=False):
    """The row whose evidence lies in `packet`, without its own history unless asked for.

    A row may only be passed over if it equals every #115 byte, needs no
    relocation exclusions and keeps the older row for the same function.
    """
    prefix = f"research/work-items/{packet}/"
    row = window
    while not row["evidence"].startswith(prefix):
        if "-relocations-wave" not in row["evidence"]:
            case.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"], row["id"])
            case.assertIsNone(row.get("relocations"), row["id"])
        case.assertNotIn("comparison_mode", row)
        case.assertIn("prior_candidate", row, f"{row['id']}: no row from {packet}")
        prior = row["prior_candidate"]
        for key in ("start", "end", "target_body_sha256"):
            case.assertEqual(prior[key], row[key], key)
        row = prior
    if history:
        return row
    return {key: value for key, value in row.items() if key != "prior_candidate"}
