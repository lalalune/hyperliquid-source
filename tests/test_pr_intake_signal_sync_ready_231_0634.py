from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_intake_signal_covers_sync_and_ready():
    text = (ROOT / ".github" / "workflows" / "pr-intake-signal.yml").read_text()
    assert "synchronize" in text
    assert "ready_for_review" in text
