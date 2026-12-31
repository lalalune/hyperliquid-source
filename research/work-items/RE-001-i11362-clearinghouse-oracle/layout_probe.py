"""Compare the legacy and observed layouts using the exchange harness types."""

from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
HARNESS = HERE.parent / "RE-010-node115-exchange-state-clones/harness"


def main():
    with tempfile.TemporaryDirectory() as work:
        tmp = Path(work)
        target = tmp / "target"
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline",
                        "--manifest-path", HARNESS / "Cargo.toml", "--target-dir", target,
                        "--", "--diagnostic-width=160"], cwd=tmp, check=True)
        deps = target / "release/deps"
        src = tmp / "src"
        shutil.copytree(HARNESS / "src", src)
        path = src / "main.rs"
        # Keep all imports and declarations. Replace only the probe entry point.
        prefix, _ = path.read_bytes().split(b'#[cfg(not(feature = "maps"))]')
        path.write_bytes(prefix + (HERE / "layout.rs").read_bytes())
        cmd = ["rustc", "+1.95.0", "--edition=2021", "--diagnostic-width=160",
               "-L", f"dependency={deps}"]
        for name in ("bytes", "indexmap", "hashbrown", "rustc_hash", "tikv_jemallocator"):
            lib, = deps.glob(f"lib{name}-*.rlib")
            cmd.extend(["--extern", f"{name}={lib}"])
        subprocess.run(cmd + ["src/main.rs", "-o", "layouts"], cwd=tmp, check=True)
        subprocess.run(["./layouts"], cwd=tmp, check=True)


if __name__ == "__main__":
    main()
