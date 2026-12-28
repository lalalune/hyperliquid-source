"""Materialize the existing clap probe, changing one locked dependency."""
from pathlib import Path
import re

root = Path("research/work-items")
project = root / "RE-002-node115-rust-vendor-wave5-census/w5_cli_chrono_rayon_rdb"
manifest = (project / "Cargo.toml").read_text(encoding="utf-8")
main = (project / "src/main.rs").read_text(encoding="utf-8").split("fn exercise_chrono_deep()")[0]
# Same extraction as RE-002-node115-clap-alloc-roles-link/rebuild.py.
main = main.replace("use std::time::Duration;\n", "") + "fn main(){exercise_clap_nofeat()}\n"
lock = (root / "RE-002-node115-clap-alloc-roles-link/clap.lock").read_text(encoding="utf-8")
other = (root / "RE-002-node115-vendor-census/build1/Cargo.lock").read_text(encoding="utf-8")
pattern = r'name = "unicode-width"\nversion = "0\.1\.1[34]"\nsource = .*\nchecksum = .*'
replacement = re.search(pattern, other)[0]
assert '"0.1.13"' in replacement and len(re.findall(pattern, lock)) == 1
for v in ("13", "14"):
    p = Path("work/c" + v)
    (p / "src").mkdir(exist_ok=True, parents=True)
    (p / "Cargo.toml").write_text(manifest[:manifest.index("chrono = ")] +
                                  manifest[manifest.index("[profile.release]"):], encoding="utf-8")
    (p / "src/main.rs").write_text(main, encoding="utf-8")
    (p / "Cargo.lock").write_text(lock if v == "14" else re.sub(pattern, replacement, lock), encoding="utf-8")
