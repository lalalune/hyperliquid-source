"""Build the L1Map layout probes in independent scratch directories."""
from pathlib import Path
import re
import subprocess
import sys

ITEMS = Path("research/work-items").resolve()
OUT = Path(sys.argv[1]).resolve()
FAMILY = "RE-001-node115-l1map-"
RUST = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu",
        "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0"]
PAYLOAD = ITEMS / (FAMILY + "payload-inserts") / "driver.rs"
COMPOSITE = ITEMS / (FAMILY + "composite-rows") / "driver.rs"
INLINE = ["-Cllvm-args=-inline-threshold=275"]
REMOVE = [*INLINE, "-Cllvm-args=-import-instr-limit=100"]


def extra_roots(source, dest, roots):
    """Keep relative module references valid in the scratch copy."""
    text = source.read_text()
    text = re.sub(r'#\[path\s*=\s*"([^"]+)"\]',
                  lambda m: f'#[path="{(source.parent / m[1]).resolve()}"]', text)
    entry = "pub fn keep() {"
    if text.count(entry) != 1:
        raise ValueError(source)
    dest.write_text(text.replace(entry, roots))
    return dest


def library(packet, mode, units, source="rows.rs", driver=PAYLOAD, options=(), roots=None):
    folder = OUT / (FAMILY + packet) / (mode + "-" + str(units))
    folder.mkdir(parents=True)
    src = ITEMS / (FAMILY + packet) / source
    if roots:
        src = extra_roots(src, folder / "rows.rs", roots)
    flags = [*RUST, f"-Ccodegen-units={units}", "--cfg", mode, "--out-dir", folder]
    subprocess.run([*flags, "--crate-name", "rows", "--crate-type=lib", "-Clinker-plugin-lto", src],
                   check=True)
    subprocess.run([*flags, *options, "--crate-type=cdylib", "-Clto=thin", "-Csave-temps",
                    "--extern", f"rows={folder}/librows.rlib", driver], check=True)
    print(packet, mode, units, flush=True)


def primary_insertions():
    # The original script applies the established priority and borrow variants.
    name = "RE-001-foundation-insert-2dc17f0"
    base = OUT / name
    subprocess.run(["bash", ITEMS / name / "build.sh", base], check=True)
    for mode in ("priority", "record", "vector"):
        folder = base / mode
        source = folder / "main.rs"
        text = source.read_text()
        if text.count("fn main() {") != 1:
            raise ValueError(source)
        source.write_text(text.replace("fn main() {", """fn main() {
    std::hint::black_box(l1_map::L1Map::<u64, u64>::insert as *const ());
    std::hint::black_box(l1_map::L1Map::<[u8; 20], u64>::insert as *const ());"""))
        subprocess.run([*RUST, "-Ccodegen-units=256", "-Csave-temps", "-Clto=thin",
                        "-Clink-arg=-Wl,--unresolved-symbols=ignore-all", "--crate-name=probe",
                        "--cfg", mode, "main.rs"], cwd=folder, check=True)


if __name__ == "__main__":
    for variant in ("heartbeat", "digest", "flag"):
        library("keyed-inserts", variant, 10, driver=COMPOSITE)
    library("owned-row-inserts", "tree", 6)
    library("owned-row-inserts", "tag", 6, source="strings.rs", options=INLINE)
    library("owned-row-inserts", "tag", 16, source="strings.rs", options=INLINE, roots="""
pub fn keep() {
    std::hint::black_box(L1Map::<String, (u64, u64, std::num::NonZeroU32, [u32; 3])>::insert as *const ());
    std::hint::black_box(L1Map::<[u8; 20], String>::insert as *const ());
    std::hint::black_box(L1Map::<String, u64>::insert as *const ());""")
    for variant in ("left", "right", "tagged"):
        library("removal-layouts", variant, 8 if variant == "tagged" else 16, options=REMOVE)
    library("removal-layouts", "owner", 8, options=REMOVE, roots="""
#[inline(never)]
fn length(map: &Map) -> usize {
    map.len()
}

pub fn keep() {
    black_box(length as *const ());""")
    primary_insertions()
