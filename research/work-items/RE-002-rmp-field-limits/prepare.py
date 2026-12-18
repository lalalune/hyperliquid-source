"""Generate field-count probes from the unchanged, locked any_inner workspace."""
from pathlib import Path
import shutil

src = Path("research/work-items/RE-002-node115-rmp-serde-any-inner-census/harness")
for mode in ("keys", "small"):
    dest = Path("work") / mode
    shutil.copytree(src, dest, dirs_exist_ok=True)
    lib = "lib_rmp/src/lib.rs"
    counts = [18, 19, 20, 21, 22, 23, 58, 59, 60]
    full = mode == "keys"
    if not full:
        counts = [3, 4, 5] + counts
    with (dest / lib).open("w") as f:
        if full:
            print((src / lib).read_text().replace("pub fn exercise_all(", "pub fn original("), file=f)
        else:
            print("#![allow(dead_code)]\nuse serde::Deserialize;", file=f)
        for n in counts:
            print(f"#[derive(Deserialize)] struct Fields{n} {{",
                  ", ".join(f"f{i}:u64" for i in range(n)), "}", file=f)
        print("pub fn exercise_all(raw: &[u8]) {" + (" original(raw);" if full else ""), file=f)
        for n in counts:
            print(f"let _ = std::hint::black_box(rmp_serde::from_slice::<Fields{n}>(raw));", file=f)
        print("}", file=f)

dest = Path("work/layout")
shutil.copytree(src, dest, dirs_exist_ok=True)
counts = (32, 34, 36, 40, 42, 44, 50, 52, 54, 60, 62, 64)
with (dest / lib).open("w") as f:
    print((src / lib).read_text().replace("pub fn exercise_all(", "pub fn original("), file=f)
    for n in counts:
        print(f"#[derive(Deserialize)] struct Record{n} {{ words: [u64; {n//8}], tail: [u16; {n%8//2}], flag: bool }}", file=f)
    print("pub fn exercise_all(raw: &[u8]) { original(raw);", file=f)
    for n in counts:
        print(f"let _ = std::hint::black_box(rmp_serde::from_slice::<Record{n}>(raw));", file=f)
    print("}", file=f)
