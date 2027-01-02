"""Rebuild the tracker, reduction and visitor objects with a retained height helper."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from ledger import HERE, ITEMS, ROOT, LAYOUTS, layout_source, require, uc
from orders import recover_object
from remaining import retain


def build(variant, folder, out):
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes", "-Awarnings"]
    if variant == "options":
        # This library has no main. Export a distinct helper in the temporary copy.
        src = (folder / "visitor.rs").read_text()
        src += "\n#[unsafe(no_mangle)]\npub fn aaa_0(n:u64) -> u64 {n.saturating_add(1)}\n"
        (out / "visitor.rs").write_text(src)
        subprocess.run([*rust, "--crate-type=lib", "--emit=obj", "-o", out / "visitor.rcgu.o",
                        out / "visitor.rs"], check=True)
    elif variant == "replay":
        (out / "dprobe.rs").write_text(retain((folder / "dprobe.rs").read_text()))
        subprocess.run([*rust, "-Ccodegen-units=2", "-Cllvm-args=-import-instr-limit=100",
                        "--emit=obj", "--out-dir", out, out / "dprobe.rs"], check=True)
    elif variant == "reduction":
        source = ITEMS / "RE-009-node115-abci-reduction-placement/probe"
        h = out / "h"
        shutil.copytree(source, h, ignore=shutil.ignore_patterns("Cargo.lock"))
        manifest = h / "Cargo.toml"
        jem = ITEMS / "RE-002-node115-deps-wave-join/jem"
        text = manifest.read_text().replace("../../../../src/", str(ROOT / "src") + "/")
        manifest.write_text(text.replace('tikv-jemallocator = "=0.6.0"', f'tikv-jemallocator = {{package="jem_abi", path="{jem}"}}'))
        (h / "src/main.rs").write_text(retain((source / "src/main.rs").read_text()))
        subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--target-dir", out / "target",
                        "--", "-Csave-temps", "-Clinker=true"], cwd=h, check=True)
        return out / "target/release/deps"
    elif variant.startswith("sets-"):
        flags = [*rust, "-Ccodegen-units=1"]
        if variant == "sets-small":
            flags.extend(["--cfg", "small_payload"])
        subprocess.run([*flags, "--crate-name", "root", "--out-dir", out, folder / "root.rs"], check=True)
        (out / "sets.rs").write_text(retain((folder / "sets.rs").read_text()))
        subprocess.run([*flags, "-Clto=thin", "--extern", f"root={out}/libroot.rlib", "-Clinker=true",
                        "-Csave-temps", "--crate-name", "sets", "-o", out / "sets", out / "sets.rs"], check=True)
    else:
        lists = ITEMS / "RE-002-node115-elf-root-lists"
        if variant == "thunks":
            spec = importlib.util.spec_from_file_location("thunk_rows", folder / "rows.py")
            rows = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(rows)
            src = rows.lists()
        else:
            require(variant == "lists", "list layout")
            src = (ITEMS / "RE-009-i3923-abci-root-lists-wave2-115/lists.rs").read_text()
        flags = [*rust, "--cfg", "small_payload"]
        subprocess.run([*flags, "--crate-name", "root", "--out-dir", out, lists / "root.rs"], check=True)
        (out / "lists.rs").write_text(retain(src))
        subprocess.run([*flags, "-Clto=thin", "--extern", f"root={out}/libroot.rlib", "-Ccodegen-units=16",
                        "--emit=obj", "--out-dir", out, out / "lists.rs"], check=True)
    return out


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for variant, (packet, starts) in LAYOUTS.items():
        with tempfile.TemporaryDirectory() as tmp:
            folder = ITEMS / packet
            directory = build(variant, folder, Path(tmp))
            source, _ = layout_source(variant)
            size = source["end"] - source["start"]
            for va in starts:
                row = recover_object(folder, va, target, directory, dict(source, end=va + size))
                records.append(dict(row, variant=variant))
            print(variant, len(starts), flush=True, file=sys.stderr)
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "layouts.json").read_text(), "visitor layout replay")


if __name__ == "__main__":
    main()
