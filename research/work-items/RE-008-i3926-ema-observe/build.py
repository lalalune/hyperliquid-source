"""Rebuild the EMA observer from repository sources. Never link or run a program."""
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-001-i3920-dexreg-within-day"


def build(extract):
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        manifest = (PRIOR / "Cargo.toml").read_text(encoding="utf-8")
        if manifest.count("../../../src/") != 3:
            raise ValueError("dependency manifest changed")
        (work / "Cargo.toml").write_text(manifest.replace("../../../src/", (ROOT / "src").as_posix() + "/"), encoding="utf-8")
        shutil.copyfile(PRIOR / "Cargo.lock", work / "Cargo.lock")
        (work / "support").mkdir()
        for f in ("Cargo.toml", "lib.rs"):
            shutil.copyfile(PRIOR / "support" / f, work / "support" / f)
        shutil.copyfile(PRIOR / "main.rs", work / "main.rs")
        location = "base/src/ema_tracker.rs"
        (work / location).parent.mkdir(parents=True)
        shutil.copyfile(HERE / location, work / location)
        triple = "x86_64-unknown-linux-gnu"
        subprocess.run(["cargo", "+1.95.0", "build", "--lib", "--release", "--offline",
                        "--locked", "--target", triple, "-p", "support", "-j", "1",
                        "--target-dir", str(work / "target")], cwd=work, check=True)
        lib = work / "target" / triple / "release/deps"
        chrono, = lib.glob("libchrono-*.rlib")
        support, = lib.glob("libsupport-*.rlib")
        subprocess.run(["rustc", "+1.95.0", "--target=" + triple, "--edition=2021",
                        "--crate-type=staticlib", "-O", "-Coverflow-checks=yes",
                        "-Ccodegen-units=16", "-Clto=thin", "-Cembed-bitcode=yes",
                        "-Csave-temps", "--extern", "chrono=" + str(chrono),
                        "--extern", "support=" + str(support), "-Ldependency=" + str(lib),
                        location], cwd=work, check=True)
        return extract(work)
