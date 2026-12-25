"""Rebuild the linked deposit harness with a nonzero word per 12-byte time."""
from pathlib import Path
import shutil
import subprocess
import sys

for directory in sys.argv[1:]:
    out = Path(directory)
    src = out/"with-niche"
    shutil.copytree(out/"src", src)
    vault = src/"bin/src/vault.rs"
    original = vault.read_text()
    assert original.count("Time([u32; 3]);") == 1
    vault.write_text(original.replace("Time([u32; 3]);", "Time(std::num::NonZeroU32, [u32;2]);"))
    args = ["--offline", "--locked", "--release", "-j4", "--target-dir", out,
            "--manifest-path", src/"bin/Cargo.toml", "--config",
            "profile.release.package.hl_i3925_dep_base.codegen-units=6"]
    for n in (11, 7):
        subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                        f"-Ccodegen-units={n}"], check=True)
        shutil.copyfile(out/"release/hl_i3925_dep_bin", out/f"niche{n}")
    marked = vault.read_text()
    vault.write_text(marked.replace("pub fn anchor() {", """
#[inline(never)]
fn advance_child<'a>(iter: &mut std::collections::btree_set::Iter<'a, User>) -> Option<&'a User> {
    iter.next()
}

pub fn anchor() {
    black_box(advance_child as *const ());"""))
    subprocess.run(["cargo", "+1.95.0", "rustc", *args, "--", "-Clink-arg=-Wl,--emit-relocs",
                    "-Ccodegen-units=7"], check=True)
    shutil.copyfile(out/"release/hl_i3925_dep_bin", out/"child")
    vault.write_text(marked)
    with vault.open("a") as f:
        f.write("\n" + Path(__file__).with_suffix(".rs").read_text())
    subprocess.run(["cargo", "+1.95.0", "test", *args, "--", "follower_demotion"], check=True)
