"""Reuse the pinned census workspace and vary the tuple's second member."""
from pathlib import Path
import shutil

src = Path("research/work-items/RE-002-node115-rmp-serde-any-inner-census/harness")
for mode, ty in (("nz", "std::num::NonZeroU32"), ("plain", "u32")):
    dest = Path("work") / ("tuple-" + mode)
    shutil.copytree(src, dest, dirs_exist_ok=True)
    lib = dest / "lib_rmp/src/lib.rs"
    original = lib.read_text(encoding="utf-8").replace("pub fn exercise_all(", "pub fn original(")
    lib.write_text(original + """
#[derive(serde::Deserialize)]
struct Unvalidated<T>(T);
pub fn exercise_all(raw: &[u8]) {
    original(raw);
    let _ = std::hint::black_box(rmp_serde::from_slice::<(String, Unvalidated<TYPE>)>(raw));
}
""".replace("TYPE", ty), encoding="utf-8")
