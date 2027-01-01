from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_record_id_is_gated_like_start():
    text = (ROOT / "tests" / "l1_shared_windows.py").read_text()
    assert "{'id', 'start', 'end', 'source_offset'}" in text
    assert "type(record['id']) is not str" in text
    assert "duplicate record id" in text
