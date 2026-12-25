"""The reverse-engineering entry sequence must work from a fresh clone.

``artifacts/**/hl-node`` is Git LFS content, so a fresh clone holds only an
LFS pointer until setup pulls it; ``make verify``/``catalogue-check``, the
ELF/FDE indexes, ``rea.py target`` and ``ghidra_plan.py`` all authenticate or
parse the real artifact and fail on the pointer. The documented sequence
must therefore run ``./scripts/setup.sh`` (which does ``git lfs pull`` and
initialises submodules) before those commands, and must state the extra
Ghidra prerequisite of the final command.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_setup_precedes_artifact_commands():
    doc = (ROOT / "docs/REVERSE-ENGINEERING.md").read_text(encoding="utf-8")
    block = doc.split("```sh", 1)[1].split("```", 1)[0]
    lines = [line.strip() for line in block.splitlines() if line.strip()]
    assert lines[0] == "./scripts/setup.sh"
    assert lines[1:] == [
        "make doctor verify catalogue-check",
        "make index fde-index",
        "python3 tools/rea.py target 115",
        "python3 tools/ghidra_plan.py --release 115",
    ]
    # The setup step is only a fix while it really materialises the LFS
    # artifacts and submodules the later commands authenticate.
    setup = (ROOT / "scripts/setup.sh").read_text(encoding="utf-8")
    assert "git lfs pull" in setup
    assert "git submodule update --init --recursive" in setup
    # ghidra_plan.py refuses to run without a Ghidra installation, which
    # setup.sh does not provide, so the doc must point at REA setup.
    assert "[REA setup](REA.md)" in doc
