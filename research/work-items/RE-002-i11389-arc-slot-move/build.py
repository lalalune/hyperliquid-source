"""Build the three source probes in fresh directories. No node image is needed."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import tomllib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PROBE = HERE.parent / "RE-002-node115-p06-tokio-push-arc-string/probe"
MODES = ("original", "move", "overlap")


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"expected one occurrence of {old!r}")
    return text.replace(old, new)


def change_slot(tokio, mode):
    """Only change the temporary probe's ownership transfer. Keep the Release."""
    mpsc = tokio / "src/sync/mpsc"
    block, queue = mpsc / "block.rs", mpsc / "list.rs"
    source = once(block.read_text(),
                  "unsafe fn write(&self, slot_index: usize, value: T) {",
                  "unsafe fn write(&self, slot_index: usize, value: *const T) -> usize {")
    source = once(source, "/// * No concurrent access to the slot.\n    pub(crate) unsafe fn write",
                  "/// * Exclusive empty slot, valid disjoint source, caller transfers ownership.\n"
                  "    pub(crate) unsafe fn write")
    operation = "copy_nonoverlapping" if mode == "move" else "copy"
    source = once(source, "ptr::write(ptr, MaybeUninit::new(value));",
                  f"ptr::{operation}(value, ptr.cast::<T>(), 1);")
    source = once(source, """// Release the value. After this point, the slot ref may no longer
        // be used. It is possible for the receiver to free the memory at
        // any point.
        self.set_ready(slot_offset);""",
                  """// The sender gives up ownership before publishing.
        // Return the offset for that Release. No further access
        // to the slot is permitted after publication.
        slot_offset""")
    block.write_text(once(source, "fn set_ready(", "pub(super) fn set_ready("))
    queue.write_text(once(queue.read_text(), "block.as_ref().write(slot_index, value);",
                          """let block = block.as_ref();
            // The by-value source cannot overlap the reserved empty slot.
            let offset = block.write(slot_index, &raw const value);
            std::mem::forget(value);
            block.set_ready(offset);"""))


def build(out, mode):
    out.mkdir(parents=True)
    shutil.copytree(PROBE / "src", out / "src")
    shutil.copytree(PROBE / "msg", out / "msg")
    shutil.copyfile(HERE / "Cargo.lock", out / "Cargo.lock")
    base = ROOT / "src/hl-node"
    patch = tomllib.loads((base / "Cargo.toml").read_text())["patch"]["crates-io"]
    cargo = once((PROBE / "Cargo.toml").read_text(), '["full", "parking_lot"]', '["sync"]')
    cargo += "\n[patch.crates-io]\n"
    for name in "cc find-msvc-tools libc pin-project-lite shlex tikv-jemalloc-sys tikv-jemallocator tokio".split():
        path = (base / patch[name]["path"]).resolve()
        if not path.is_relative_to(ROOT / "src"):
            raise ValueError(path)
        if name == "tokio":
            path = Path(shutil.copytree(path, out / "tokio"))
            if mode != "original":
                change_slot(path, mode)
        cargo += f"{name} = {{ path = '{path}' }}\n"
    (out / "Cargo.toml").write_text(cargo)
    env = dict(os.environ, CARGO_TARGET_DIR=str(out / "target"), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", RUSTFLAGS="")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--locked", "--release", "--offline", "--",
                    "-Ccodegen-units=16", "-Csave-temps", "--emit=llvm-ir"], cwd=out, env=env, check=True)
    if mode == "move":
        (out / "tests").mkdir()
        shutil.copyfile(HERE / "ownership.rs", out / "tests/ownership.rs")
        subprocess.run(["cargo", "+1.95.0", "test", "--locked", "--release", "--offline",
                        "--test", "ownership"], cwd=out, env=env, check=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("out", type=Path, help="new directory outside the checkout")
    ap.add_argument("--mode", choices=MODES)
    args = ap.parse_args()
    for mode in [args.mode] if args.mode else MODES:
        print("building", mode, flush=True)
        build(args.out.resolve() / mode, mode)
