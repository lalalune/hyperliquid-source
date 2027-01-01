"""README component links must point at real COMPONENTS.md heading anchors."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _anchor(heading):
    slug = re.sub(r"[^a-z0-9 _-]", "", heading.strip().lower())
    return slug.replace(" ", "-")


def test_readme_component_anchors_exist():
    components = (ROOT / "docs" / "COMPONENTS.md").read_text()
    headings = {_anchor(h) for h in re.findall(r"^#{1,6}\s+(.*)$", components, re.M)}
    readme = (ROOT / "README.md").read_text()
    linked = re.findall(r"\]\(docs/COMPONENTS\.md#([a-z0-9-]+)\)", readme)
    assert linked, "expected component links in README"
    assert [a for a in linked if a not in headings] == []
