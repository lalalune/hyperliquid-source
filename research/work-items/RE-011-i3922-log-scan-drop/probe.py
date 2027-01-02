"""Build only independent Rust. No ELF input is consumed here."""
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKETS = Path.cwd() / "research/work-items"
WAIT = PACKETS / "RE-011-i3922-permit-wait/harness"
READ = PACKETS / "RE-011-i3922-store-range/harness"
ACQUIRE = WAIT / "evm_rpc/src/expensive_call_limiter.rs"
STORE = READ / "evm_rpc/src/evm_store.rs"
READER = READ / "db/src/block_reader.rs"
TIMED, BACKGROUND = WAIT / "base/src/lu.rs", READ / "base/src/lu.rs"
INPUTS = [ACQUIRE, STORE, READER, TIMED, BACKGROUND,
          *(HERE / f for f in ("Cargo.toml", "Cargo.lock", "seconds.rs", "scan.rs", "probe.py"))]
RUST = ["rustc", "+1.95.0", "--crate-name", "model", "--edition=2021", "-O",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin"]


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError(f"unexpected harness text for {old}")
    return source.replace(old, new)


def source(control=False):
    # Compose the two previously recovered suspension points. Keep their
    # independent support modules separate and omit both earlier test drivers.
    head = ACQUIRE.read_text().split("#[inline(never)]\nfn drive")[0]
    head = once(head, "use std::future::Future;", "#[cfg(test)] use std::future::Future;")
    head = once(head, '#[path = "../../base/src/lu.rs"]\nmod lu;', 'mod lu {\n' + TIMED.read_text() + '\n}')
    reader = once(READER.read_text(), 'lu::background', 'lu_bg::background')
    reader = once(reader, 'Row([0; 124])', 'Row { pre: [0; 32], bloom: [0; 256], tail: [0; 60] }')
    store = STORE.read_text().split("#[inline(never)]\nfn drive")[0]
    store = store[store.index("#[derive(Clone, Copy, Default)]"):]
    store = once(store, "pad: [u64; 10],", "first: Reader, second: Reader,")
    store = once(store, "pub struct Row([u64; 124]);",
                 "#[repr(C)]\npub struct Row { pre: [u64; 32], bloom: Bloom, tail: [u64; 60] }")
    store = once(store, "&mut self.0", "&mut self.pre")
    store = once(store, "StringPayload(String),", "E01,")
    store = once(store, "E21,", "StringPayload(String),")
    store = once(store, "E26,", "Elapsed(std::time::Duration),")
    scan = (HERE / "scan.rs").read_text()
    if control:
        scan = once(scan, "type Bloom = [u8; 256];", "type Bloom = [u8; 128];")
    return (head + "\nmod lu_bg {\n" + BACKGROUND.read_text() + "\n}\nmod reader {\n"
            + reader + "\n}\nuse reader::*;\n" + store + scan)


def dependencies(work):
    work.mkdir(parents=True, exist_ok=True)
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--lib", "-j1", "--target-dir", work], cwd=HERE, check=True)
    deps = work / "release/deps"
    args = [*RUST, "-L", f"dependency={deps}", "--extern", f"permit={deps.parent}/libpermit.rlib"]
    for name in ("tokio", "tikv_jemallocator", "anyhow", "bytes"):
        lib, = sorted(deps.glob(f"lib{name}-*.rlib"))
        args.extend(["--extern", f"{name}={lib}"])
    return args


def compile_probe(work, flags, test=False, control=False):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        (folder / "probe.rs").write_text(source(control))
        mode = ["--test"] if test else ["-Csave-temps"]
        subprocess.run([*flags, *mode, "probe.rs"], cwd=folder, check=True)
        if test:
            # This executable is the independently built probe test suite.
            subprocess.run([folder / "model", "--test-threads=1"], cwd=folder, check=True)
            return
        return [p.read_bytes() for p in sorted(folder.glob("model.model*.rcgu.o"))]
