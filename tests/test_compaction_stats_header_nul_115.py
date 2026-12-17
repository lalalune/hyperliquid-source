"""Embedded NULs end compaction-stats header strings, as C %s reads them."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import compaction_stats_header_115 as m


def test_label_stops_at_nul():
    assert m.header_row("Level\x00JUNK") == m.header_row("Level")


def test_name_stops_at_nul():
    assert m.format_header("db\x00JUNK", "Level") == m.format_header("db", "Level")


def test_display_name_stops_at_nul():
    names = dict(m.SECOND)
    names[1] = "Files\x00JUNK"
    assert m.header_row("Level", names) == m.header_row("Level")
