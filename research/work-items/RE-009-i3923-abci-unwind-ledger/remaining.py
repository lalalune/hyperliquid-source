"""Rebuild the objects needed for the remaining registered ABCI unwind data gaps."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile

from ledger import ADDRESS_MAP, DRAIN, ENUMS, FINAL_INPUTS, HERE, ITEMS, LIVE, ROOT, final_source, require, uc
from orders import recover_object


def retain(src):
    """Keep one extra function in the compilation unit. No frame or code bytes are patched."""
    src = src.replace("../../../src/", str(ROOT / "src") + "/").replace("../RE-", str(ITEMS) + "/RE-")
    require("fn main() {" in src, "probe entry")
    src = src.replace("fn main() {", "fn main() {\n    std::hint::black_box(height_1 as fn(u64) -> u64);")
    return src + "\n#[inline(never)]\nfn height_1(n: u64) -> u64 { n.saturating_add(1) }\n"


def build(out, packet, variant):
    rust = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes"]
    folder = ITEMS / packet
    if packet == DRAIN:
        (out / "probe.rs").write_text(retain((folder / "probe.rs").read_text()))
        subprocess.run([*rust, "-Awarnings", "--emit=obj", "-Clto=thin", "-Ccodegen-units=8", "probe.rs"],
                       cwd=out, check=True)
    elif packet == LIVE:
        jem = ITEMS / "RE-002-i3929-sysroot-btree-fromiter-census/harness/jem_abi.rs"
        subprocess.run([*rust, "--crate-type=rlib", "--crate-name=tikv_jemallocator", "-Cembed-bitcode=yes",
                        "-o", out / "libjem.rlib", jem], check=True)
        rust.append("-Cllvm-args=-threads=1")
        bridge = ITEMS / "RE-009-node115-abci-maintenance-identity/tracker_boundary.rs"
        (out / "bridge.rs").write_text(bridge.read_text().replace("clock: [u64; 2]", "clock: [u32; 3]"))
        subprocess.run([*rust, "--crate-type=rlib", "-Clto=off", "-Cembed-bitcode=yes", "-Ccodegen-units=1",
                        out / "bridge.rs", "--out-dir", out], check=True)
        (out / "boundary.rs").write_text(retain((folder / "boundary.rs").read_text()))
        subprocess.run([*rust, "--extern", f"tikv_jemallocator={out}/libjem.rlib", "--extern",
                        f"bridge={out}/libbridge.rlib", "--emit=obj", "--cfg", "live", "--cfg", variant,
                        "-Clto=thin", "-Ccodegen-units=3", "-Cllvm-args=-import-instr-limit=160",
                        out / "boundary.rs", "--out-dir", out], check=True)
    elif packet == ENUMS:
        args = [*rust, "-Csymbol-mangling-version=v0", "-Aunexpected_cfgs", "-Ccodegen-units=1", "-Awarnings"]
        subprocess.run([*args, "--crate-name", "root", "--out-dir", out, folder / "root.rs"], check=True)
        src = (folder / "enums.rs").read_text()
        if variant != "root_word":
            # Keep only the selected visitor reachable so its FDE is last in the object.
            src = src.replace("#[unsafe(no_mangle)]", "")
            root = "std::hint::black_box([ENUMS, STRUCTS, CALLERS]);"
            require(src.count(root) == 1 and variant in ("root_plain4", "root_plain7"), "enum root")
            src = src.replace(root, f"std::hint::black_box({variant} as *const ());")
        (out / "enums.rs").write_text(retain(src))
        subprocess.run([*args, "-Clto=thin", "--extern", f"root={out}/libroot.rlib", "-Clinker=true",
                        "-Csave-temps", "--crate-name", "enums", "-o", out / "enums", out / "enums.rs"], check=True)
    else:
        require(packet == ADDRESS_MAP, "writer packet")
        spec = importlib.util.spec_from_file_location("address_map", folder / "verify.py")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        module.w.objects((folder / "harness/host/src/lib.rs").read_text())
        return Path(module.w._folder.name) / "shared" / module.w.TRIPLE / "release/deps", module
    return out, None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    records = []
    for packet, variant in dict.fromkeys(FINAL_INPUTS.values()):
        with tempfile.TemporaryDirectory() as tmp:
            # Retain the writer module until its temporary objects have been read.
            directory, owner = build(Path(tmp), packet, variant)
            for va, case in FINAL_INPUTS.items():
                if case == (packet, variant):
                    source, _ = final_source(va)
                    record = recover_object(ITEMS / packet, va, target, directory, source)
                    records.append(dict(record, variant=variant))
    data = json.dumps(dict(target_sha256=uc.SHA256, records=records), default=bytes.hex, indent=2, sort_keys=True) + "\n"
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "remaining.json").read_text(), "remaining frame replay")


if __name__ == "__main__":
    main()
