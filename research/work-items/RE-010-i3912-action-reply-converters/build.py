"""RE-010 #3912. Build the error converter with the recovered public codes, offline."""
import os
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
OLD = HERE.with_name("RE-015-node115-action-error-describe")
CONFIG = HERE.with_name("RE-015-node115-constants-cgu-order")
sys.path.insert(0, str(HERE.with_name("RE-010-i3912-action-public-codes")))
from check_codes import rust, need


def build(out):
    harness = out / OLD.name / "harness"
    config = out / CONFIG.name / "harness/global_constants"
    shutil.copytree(OLD / "harness", harness)
    shutil.copytree(CONFIG / "harness/global_constants", config)
    manifest = config / "Cargo.toml"
    text = manifest.read_text(encoding="utf-8")
    for old, new in [("=1.0.152", "=1.0.154"), ("=0.26.2", "=0.26.3")]:
        need(text.count(old) == 1, "expected config dependency")
        text = text.replace(old, new)
    manifest.write_text(text, encoding="utf-8")
    shutil.copyfile(HERE / "rebuild.lock", harness / "Cargo.lock")

    # Keep the original Display stand-in. Only the public-code table changes.
    errors = harness / "errs/src/lib.rs"
    fmt = "impl std::fmt::Display for ErrorCode"
    _, display = errors.read_text(encoding="utf-8").split(fmt)
    errors.write_text(rust()[0] + fmt + display, encoding="utf-8")
    main = harness / "app/src/main.rs"
    main.write_text("""#[global_allocator]
static ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;
fn main() {
    let e = std::hint::black_box(errs::ErrorCode::V7);
    std::hint::black_box(msgs::describe(&e, std::hint::black_box(true)));
    msgs::collect_codes(std::hint::black_box(&[e]), std::hint::black_box(&mut Vec::new()));
}
""", encoding="utf-8")
    # A second element layout keeps the reserve helper generic over size and alignment.
    with (harness / "msgs/src/lib.rs").open("a") as f:
        f.write("""
#[inline(never)]
pub fn collect_codes(rows: &[errs::ErrorCode], codes: &mut Vec<u32>) {
    codes.reserve(rows.len());
    for row in rows {
        codes.push(row.code());
    }
}
""")
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"),
               RUSTFLAGS="-C link-arg=-Wl,--emit-relocs")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "-j4"],
                   cwd=harness, env=env, check=True)
    print(out / "target/release/app")


if __name__ == "__main__":
    dst = Path(sys.argv[1]).resolve()
    need((ROOT / "work").resolve() in dst.parents and not dst.exists(), "new directory under work/")
    build(dst)
