"""Build the Loaded vector reader, using only existing #115 models and the locked allocator."""
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ITEMS, ROOT = HERE.parent, HERE.parents[2]
SER = "RE-005-node115-serialization-"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import digest, require  # noqa: E402

RUSTC = ["rustc", "+1.95.0", "-Copt-level=3", "-Coverflow-checks=yes", "-Csymbol-mangling-version=v0",
         "--edition=2021", "-Adead_code"]
PATH = Path("z_forks/bincode-fork/src/de/decoder.rs")
PEERS = ITEMS / (SER + "peer-chain")
TYPES = ITEMS / "RE-008-node115-consensus-identity-batch-16/source/messages.rs"
VECTOR = ITEMS / "RE-005-node115-bincode-fork-owned-element-decoders/harness/bincode_fork/src/lib.rs"
ARC = ITEMS / (SER + "header-inline-address") / "arc.rs"
LOCK = ITEMS / (SER + "peer-entry-decode") / "harness/Cargo.lock"
PINS = {
    PEERS / "build.py": "1fb051ca14a4c0e937893957dfc186bcee2197664fd2cd7c54d194cd62593a3c",
    TYPES: "ea8f597c1b1ecced94cb835e9181ec8ab806bf16edfcf9d8deb1408a7431ff71",
    VECTOR: "2a15cdce42bcd931a0204a895c570d04415b6bc91b53616db94ecddcb75d09ed",
    ARC: "f32d1e6b23beda5cc4b3be59efbb62a8e1fb8f1f1abcb996f39a1b9364a30d0b",
    LOCK: "bc7c5f75000ae1358849c542e4816cfddf8e35287fface7ce1e34bd242a6b3dd",
}


def prepare(out):
    for path, expected in PINS.items():
        require(digest(path.read_bytes()) == expected, f"input changed: {path.name}")
    peer = runpy.run_path(str(PEERS / "build.py"))
    cache = ROOT / "work/i3907-dispatch-tables/peer-cargo"
    cache.parent.mkdir(parents=True, exist_ok=True)
    allocator = peer["allocator"](cache)
    # Keep the peer packet's actual variable-width u64 length reader. The
    # directory and whitespace are inputs to the refund Location experiment.
    fork = peer["fork"]()
    first, last = fork.index("pub trait Reader"), fork.index("pub trait Decode: Sized")
    reader = fork[first:last].replace("}\n\npub struct SliceReader", "}\npub struct SliceReader")
    require(reader.splitlines()[92].index("self.bytes_read -= n;") == 12, "refund coordinate")
    (out / PATH).parent.mkdir(parents=True)
    (out / PATH).write_text(reader)
    (out / "fork.rs").write_text(fork[:first] + f'include!("{PATH}");\n' + fork[last:])
    original = VECTOR.read_text()
    vec = original[original.index("#[inline(never)]\npub fn decode_vec_with"):
                   original.index("impl<T: Decode> Decode for Vec")]
    require(vec in fork, "two reader sources disagree")
    (out / "reader.rs").write_text(vec)
    # Reuse the actual RE-008 models through Loaded, with no invented middle field.
    code = TYPES.read_text().split("/// A header with its rows")[0]
    code = code.replace("BTreeMap, BTreeSet,", "BTreeMap,").replace("use std::hint::black_box;", "")
    (out / "messages.rs").write_text(code + (HERE / "append.rs").read_text())
    for name in ("probe.rs", "cases.rs"):
        shutil.copyfile(HERE / name, out / name)
    for name, path, units in [("arc", ARC, 1), ("bincode_fork", "fork.rs", 1), ("messages", "messages.rs", 16)]:
        subprocess.run(RUSTC + ["--crate-type=rlib", "-Cembed-bitcode=yes", f"-Ccodegen-units={units}",
                       "--crate-name=" + name, path], cwd=out, check=True)
    flags = RUSTC + ["-Ccodegen-units=4", "--crate-name=node", "-Ldependency=."]
    for name in ("messages", "arc", "bincode_fork"):
        flags += ["--extern", f"{name}=lib{name}.rlib"]
    return flags + ["-Ldependency=" + str(allocator.parent), "--extern", "tikv_jemallocator=" + str(allocator)]


def link(out, flags, default=False):
    folder = out / ("default" if default else "selected")
    folder.mkdir()
    limit = [] if default else ["-Cllvm-args=-import-instr-limit=70"]
    subprocess.run(flags + ["-Clto=thin", *limit, "-Csave-temps", "--emit=link", "--out-dir", folder,
                            "probe.rs"], cwd=out, check=True)
    return folder


def exercise(out, flags):
    subprocess.run(flags + ["--test", "probe.rs", "-o", "rust-tests"], cwd=out, check=True)
    subprocess.run([out / "rust-tests", "--test-threads=1"], cwd=out, check=True)
