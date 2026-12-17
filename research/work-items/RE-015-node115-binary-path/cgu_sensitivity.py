"""Rebuild harness/ in place with other codegen-unit settings (fresh target dir each), print the binary_path size, restore Cargo.toml.

Static analysis only. Records the build sensitivity noted in README.md.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import verify as v


def main() -> None:
    cargo = HERE / "harness" / "Cargo.toml"
    orig = cargo.read_text()
    v.require("codegen-units = 256" in orig, "committed harness is not at 256 units")
    settings = [("codegen-units = 16", orig.replace("codegen-units = 256", "codegen-units = 16")),
                ("codegen-units line removed (default 16)", orig.replace("codegen-units = 256" + chr(10), ""))]
    for label, text in settings:
        v.require(text != orig, "setting %s did not change Cargo.toml" % label)
        with tempfile.TemporaryDirectory(prefix="re015-bpath-cgu-") as td:
            env = dict(os.environ, CARGO_TARGET_DIR=td, RUSTFLAGS=v.EMIT_RELOCS)
            try:
                cargo.write_text(text)
                subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-q"], cwd=HERE / "harness", env=env, check=True)
            finally:
                cargo.write_text(orig)
            e = v.Elf((Path(td) / "release" / "app").read_bytes())
            va, n, sym = e.symbol(v.SYM)
            print("%s: %s %d B (node %d B)" % (label, sym, n, v.FN_END - v.FN_VA))


if __name__ == "__main__":
    main()
