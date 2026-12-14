"""The data-row label is a C string: an embedded NUL ends it.

The formatter at 0x5eed6f0 passes the label as a char* to its single
__snprintf_chk call (the %4s conversion), so "L0\\x00junk" formats
exactly like "L0". The model interpolated the whole Python string, so
the bytes after the NUL lengthened the row and shifted every metric
column. The header formatter model already truncates its strings at
the NUL; this pins the same reading for the data row.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import compaction_data_row_115 as m


def sample_metrics():
    return {key: float(key) for key in range(1, 22)}


def test_label_stops_at_embedded_nul():
    metrics = sample_metrics()
    assert m.format_row("L0\x00junk", metrics) == \
        m.format_row("L0", metrics)
    assert m.format_row_bytes("Sum\x00", metrics) == \
        m.format_row_bytes("Sum", metrics)
    assert "junk" not in m.format_row("L0\x00junk", metrics)


def test_label_without_nul_unchanged():
    metrics = sample_metrics()
    row = m.format_row("L12", metrics)
    assert row.startswith(" L12 ")
    assert row.endswith("\n")
