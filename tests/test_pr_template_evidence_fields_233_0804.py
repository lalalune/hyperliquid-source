from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# Exact field names CONTRIBUTING.md requires at the start of a line in
# every PR's ## Evidence section.
FIELDS = [
    "Change types:",
    "Test results:",
    "Proof of change:",
    "Runtime logs:",
    "UI video:",
    "Benchmarks:",
    "On-device testing:",
]


def test_pr_template_prompts_required_evidence_fields():
    template = (ROOT / ".github/pull_request_template.md").read_text()
    contributing = (ROOT / "CONTRIBUTING.md").read_text()
    assert "## Evidence" in template
    for field in FIELDS:
        assert field in contributing
        assert field in template, f"template does not prompt for {field}"
