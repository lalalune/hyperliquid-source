"""Build the IP config closures from net-utils and the earlier reader. Never run the driver."""
from pathlib import Path
import os
import subprocess
import sys

HERE = Path(__file__).resolve().parent
READER = HERE.parent / "RE-012-node115-ip-config-reader/model/src/lib.rs"
SRC = HERE.parents[2] / "src/net-utils/src/rate_config/file.rs"


def build(work, units, changed=False):
    out = work / ("control" if changed else "valid")
    out.mkdir()
    reader, source = READER.read_text(encoding="utf-8"), SRC.read_text(encoding="utf-8")
    start = source.rindex("#[inline(never)]", 0, source.index("fn savep<"))
    end = source.index("#[inline(never)]", start + 1)
    writer = source[start:end]
    if changed:
        writer = writer.replace("savep {path}", "saveX {path}")
    model = reader[:reader.index("/// MultiplierStore")].replace("use boundary::", "use transport_savep::")
    model += "use transport_savep::prepare as ensure_dirs;\nuse anyhow::Result;\n" + writer
    model += """
#[inline(never)]
pub fn store(v: &AlertConfig, path: &str) -> anyhow::Result<()> {
    savep(v, path, transport_savep::stage)
}
#[inline(never)]
pub fn load(path: &str) -> anyhow::Result<AlertConfig> {
    read_from_file(path)
}
"""
    model += reader[reader.index("pub mod ext_a"):]
    (out / "model.rs").write_text(model, encoding="utf-8")
    deps = work / "locked/release/deps"
    args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Coverflow-checks=yes",
            f"-Ccodegen-units={units}", "-L", f"dependency={deps}", "--out-dir", str(out)]
    for name in ("anyhow", "serde", "serde_json", "rmp_serde", "tikv_jemallocator", "transport_savep"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    subprocess.run(args + ["--crate-type=rlib", "-Clinker-plugin-lto", "-Crelocation-model=pic",
                           str(out / "model.rs")], check=True)
    subprocess.run(args + ["--extern", f"model={out}/libmodel.rlib", "-Clto=thin", "-Csave-temps",
                           "-Crelocation-model=pie", str(HERE / "driver.rs")], check=True)


if __name__ == "__main__":
    work = Path(sys.argv[1]).resolve()
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--manifest-path", str(HERE / "Cargo.toml"), "--target-dir", str(work / "locked")],
                   env=dict(os.environ, RUSTFLAGS="-Csave-temps"), check=True)
    build(work, 2)
    build(work, 2, changed=True)
