from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_evidence_template_prompts_required_packet_fields():
    text = (ROOT / "research" / "templates" / "EVIDENCE.md").read_text()
    # CONTRIBUTING.md required evidence packet: negative controls and
    # before/after build/comparison results are mandatory fields.
    assert "## Negative controls" in text
    assert "## Before/after results" in text
