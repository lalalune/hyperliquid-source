"""Compile-only comparison of the borrowed-guard checkpoint control, 0x452aab0."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import tomllib

from ledger import HERE, ITEMS, ROOT, check_blocking, require, uc

STEP = ITEMS / "RE-009-node115-i3923-step2-b"
BASE = ITEMS / "RE-001-node115-foundation-blocking"
NET = ROOT / "src/net-utils"
VA = 0x452AAB0


def replace_once(text, old, new):
    require(text.count(old) == 1, "source anchor: " + old)
    return text.replace(old, new)


def split_reset(source):
    """One restore implementation. On success disarm the guard before calling restore."""
    # Keep the line numbers of panic locations in worker.rs unchanged.
    source = replace_once(source, "impl Drop for Reset {\n        fn drop(&mut self) {",
                          "struct Guard<'a>(&'a mut Reset); impl Drop for Guard<'_> { "
                          "#[inline(always)] fn drop(&mut self) { self.0.unwind() } } "
                          "impl Reset { #[inline(never)] fn unwind(&mut self) { self.restore() } }\n"
                          "    impl Reset { fn restore(&mut self) {")
    source = replace_once(source, "let _reset = Reset {", "let mut _reset = Reset {")
    return replace_once(source, "        crate::runtime::context::exit_runtime(f)\n",
                        "        let guard = Guard(&mut _reset); let value = crate::runtime::context::exit_runtime(f); "
                        "std::mem::forget(guard); _reset.restore(); value\n")


def prepare(out):
    deps = tomllib.loads((NET / "Cargo.toml").read_text())["patch"]["crates-io"]
    foundation = out / "foundation"
    foundation.mkdir()
    text = (BASE / "Cargo.toml").read_text()
    text = replace_once(text, '"full"', '"fs","io-util","io-std","macros","net","rt","rt-multi-thread","sync","time"')
    text += "\n[patch.crates-io]\n"
    names = ("bytes cfg-if libc lock_api mio parking_lot parking_lot_core pin-project-lite proc-macro2 "
             "quote scopeguard smallvec socket2 syn tokio tokio-macros unicode-ident")
    for name in names.split():
        path = NET / deps[name]["path"]
        if name == "tokio":
            require(path.name == "tokio-1.53.1", "Tokio version")
            shutil.copytree(path, out / "tokio")
            path = out / "tokio"
            worker = path / "src/runtime/scheduler/multi_thread/worker.rs"
            worker.write_text(split_reset(worker.read_text()))
        text += f'{name} = {{ path = "{path}" }}\n'
    (foundation / "Cargo.toml").write_text(text)
    lib = (BASE / "lib.rs").read_text().replace("../../../src/node115-base", str(ROOT / "src/node115-base"))
    (foundation / "lib.rs").write_text(lib)
    linked = (ROOT / "src/node115-abci/src/abci_hash.rs").read_text()
    func, = re.findall(r"^pub fn compute_linked_l1_digest\(.*?^\}", linked, re.MULTILINE | re.DOTALL)
    (out / "linked.rs").write_text(func + "\n")


def explicit_buffers(out):
    """Model the observed register inputs explicitly. This is a probe, not a production Rust API."""
    code = (STEP / "checkpoint.rs").read_text().replace("../../../src/", str(ROOT / "src") + "/")
    for name in ("checkpoint", "operation"):
        mode = ", mode: u32" if name == "checkpoint" else ""
        code = replace_once(code, f"fn {name}(t: Inputs<'_>{mode}) -> [u8; 32]",
                            f"fn {name}<'a>(dst: &'a mut std::mem::MaybeUninit<[u8; 32]>, "
                            f"t: &mut Inputs<'_>{mode}) -> &'a mut [u8; 32]")
    code = replace_once(code, "move || operation(t)", "move || operation(dst, t)")
    code = replace_once(code, "compute_linked_l1_digest(t.bytes, t.raw)", "dst.write(compute_linked_l1_digest(t.bytes, t.raw))")
    driver = replace_once((STEP / "driver.rs").read_text(), " as fn(_, _) -> _",
                          " as for<'a, 'b> fn(&'a mut std::mem::MaybeUninit<[u8; 32]>, "
                          "&mut adapter::Inputs<'b>, u32) -> &'a mut [u8; 32]")
    (out / "checkpoint.rs").write_text(code)
    (out / "driver.rs").write_text(driver)


def build(out, *, explicit=False, neighbor=False):
    src = STEP.relative_to(ROOT)
    if explicit:
        explicit_buffers(out)
        src = out
        if neighbor:
            with (out / "checkpoint.rs").open("a") as lib:
                lib.write("\n#[inline(never)]\npub fn checkpoint_height(input: Inputs<'_>) -> u64 {\n    *input.height\n}\n")
            driver = out / "driver.rs"
            driver.write_text(replace_once(driver.read_text(), "fn main() {",
                                           "fn main() {\n    std::hint::black_box(adapter::checkpoint_height as fn(_) -> _);"))
    prepare(out)
    env = dict(os.environ, CARGO_PROFILE_RELEASE_CODEGEN_UNITS="64", CARGO_INCREMENTAL="0",
               RAYON_NUM_THREADS="1", LINKED_SOURCE=str(out / "linked.rs"))
    for name in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(name, None)

    def run(args):
        subprocess.run(args, cwd=ROOT, env=env, check=True)

    run(["cargo", "+1.95.0", "build", "--manifest-path", out / "foundation/Cargo.toml", "--offline",
         "--release", "--target-dir", out / "deps", "-j2"])
    deps = out / "deps/release/deps"
    tokio, = deps.glob("libtokio-*.rlib")
    flags = ["rustc", "+1.95.0", "--edition=2024", "--target=x86_64-unknown-linux-gnu", "-Copt-level=3",
             "-Coverflow-checks=yes", "-Cllvm-args=-threads=1"]
    run([*flags, "--crate-name", "node115_abci_blake3", "--crate-type", "rlib", "-Cembed-bitcode=yes",
         "--out-dir", out, "src/node115-abci-blake3/src/lib.rs"])
    flags.extend(["-Ccodegen-units=3", "-L", f"dependency={out}", "-L", f"dependency={deps}"])
    adapter = [*flags, "--extern", f"tokio={tokio}", "--extern", f"node115_abci_blake3={out}/libnode115_abci_blake3.rlib",
               "--crate-name", "adapter", "--crate-type", "rlib", "-Cembed-bitcode=yes", "-Crelocation-model=pic",
               "-Clto=off", "--out-dir", out, src / "checkpoint.rs"]
    run(adapter)
    symbols = subprocess.check_output(["nm", "-g", "--defined-only", out / "libadapter.rlib"], text=True)
    queue, = re.findall(r" T (_ZN5tokio\S*21push_back_or_overflow17h[a-f0-9]+E)$", symbols, re.MULTILINE)
    run([*adapter, f"-Cllvm-args=-force-attribute={queue}:alwaysinline"])
    run([*flags, "--crate-name", "driver", "-Csave-temps", "-Clto=thin", "-Clinker=true",
         "-Cllvm-args=-inline-threshold=120", "--extern", f"adapter={out}/libadapter.rlib",
         "--out-dir", out, src / "driver.rs"])


def extract(out):
    from elftools.elf.elffile import ELFFile
    hits = []
    for path in out.glob("driver.adapter.*.rcgu.o"):
        raw = path.read_bytes()
        obj = uc.Object(raw)
        symbols = ELFFile(io.BytesIO(raw)).get_section_by_name(".symtab")
        for names, section, offset, size in obj.functions():
            if not any(n.startswith("_ZN7adapter10checkpoint17h") for n in names):
                continue
            body, _ = obj.body(section, offset, size)
            calls = []
            for at, (kind, index, addend) in sorted(obj.relocations(section).items()):
                if not offset <= at < offset + size:
                    continue
                symbol = symbols.get_symbol(index)
                name = symbol.name or symbols.elffile.get_section(symbol["st_shndx"]).name
                for token in ("adapter9operation", "panic_access_error", "exit_runtime..Reset",
                              "block_in_place5Reset6unwind", "_Unwind_Resume"):
                    if token in name:
                        require(addend == -4 and kind in (4, 9), "call relocation")
                        calls.append([at - offset, kind, token])
            frame = obj.frame(section, offset)
            hits.append(dict(body=body.hex(), calls=calls, frame={k: frame[k] for k in ("start", *uc.FIELDS, "sites")}))
    result, = hits
    return result


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--stdout", action="store_true")
    args = parser.parse_args()
    target = uc.load_target()
    with tempfile.TemporaryDirectory() as tmp:
        build(Path(tmp))
        record = extract(Path(tmp))
    code = target.body(VA, target.fdes[VA]["end"] - VA)
    record.update(target_sha256=uc.SHA256, start=VA, target_body_sha256=hashlib.sha256(code).hexdigest())
    data = json.dumps(record, default=bytes.hex, indent=2) + "\n"
    check_blocking(target, json.loads(data))
    import capstone
    decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    for raw, expected in ((code, 231), (bytes.fromhex(record["body"]), 235),
                          ((STEP / "compiler.bin").read_bytes(), 248)):
        instructions = list(decoder.disasm(raw, 0))
        require(len(instructions) == expected and sum(i.size for i in instructions) == len(raw),
                "checkpoint instruction count")
        if expected == 235:
            moves = [(i.address, i.mnemonic) for i in instructions if 0x309 <= i.address < 0x31a]
            require(moves == [(offset, "movups") for offset in (0x309, 0x30e, 0x313, 0x317)], "result copy")
    if args.stdout:
        print(data, end="")
    else:
        require(data == (HERE / "blocking.json").read_text(), "checkpoint replay")


if __name__ == "__main__":
    main()
