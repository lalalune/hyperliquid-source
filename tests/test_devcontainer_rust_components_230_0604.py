"""The devcontainer image must carry the components rust-toolchain.toml pins."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_devcontainer_installs_pinned_rust_components():
    toolchain = (ROOT / "rust-toolchain.toml").read_text()
    assert '"rustfmt"' in toolchain and '"clippy"' in toolchain
    dockerfile = (ROOT / ".devcontainer" / "Dockerfile").read_text()
    install = [line for line in dockerfile.splitlines() if "rustup toolchain install 1.95.0" in line]
    assert install and "--component rustfmt,clippy" in install[0]
