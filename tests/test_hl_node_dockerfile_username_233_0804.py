from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_hl_node_dockerfile_honours_username_arg():
    text = (ROOT / "src/hl-node/Dockerfile").read_text()
    # ARG USERNAME is configurable, so the default name may appear only in
    # its declaration; VOLUME and the default --data-dir must follow the
    # configured user (WORKDIR already expands ${USERNAME}, and hl/data is
    # the documented default data directory relative to it).
    assert text.count("hluser") == 1
    assert "ARG USERNAME=hluser" in text
    volume = next(line for line in text.splitlines() if line.startswith("VOLUME"))
    assert "${USERNAME}" in volume
    assert '"/home/hluser/hl/data"' not in text
