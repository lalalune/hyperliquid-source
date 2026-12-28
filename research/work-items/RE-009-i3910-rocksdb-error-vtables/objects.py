"""Probe build, ELF object reader and node reader for match.py. Reads files only."""
import hashlib, os, struct, subprocess, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from elf_index import sections  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VENDOR = "src/node115-db/vendor/rocksdb-0.21.0/src/lib.rs"
ANYHOW = "src/node115-base/vendor/anyhow-1.0.86"
HASH = chr(35)
MANIFEST = """[package]
name = "probe"
version = "0.1.0"
edition = "2021"
[dependencies]
rocksdb = { path = "rocksdb" }
anyhow = { path = "ANYHOW" }
[profile.release]
lto = "thin"
codegen-units = 16
overflow-checks = true
[workspace]
"""


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def build(out):
    text = (ROOT / VENDOR).read_text(encoding="utf-8")
    layout = text[text.index(HASH + "[derive(Debug, Clone, PartialEq, Eq)]\npub struct Error"):text.index("impl Error {")]
    methods = text[text.index("impl error::Error for Error"):text.index(HASH + "[cfg(test)]\nmod test")]
    (out / "rocksdb/src").mkdir(parents=True)
    (out / "src").mkdir()
    (out / "rocksdb/src/lib.rs").write_text(
        "// Error and its methods from rust-rocksdb 0.21.0, Apache-2.0\nuse std::error;\nuse std::fmt;\n" + layout +
        "impl Error { pub fn new(message: String) -> Error { Error { message } } }\n" + methods, encoding="utf-8")
    (out / "rocksdb/Cargo.toml").write_text(
        "[package]\nname = \"rocksdb\"\nversion = \"0.21.0\"\nedition = \"2018\"\n", encoding="utf-8")
    (out / "Cargo.toml").write_text(MANIFEST.replace("ANYHOW", str(ROOT / ANYHOW)), encoding="utf-8")
    (out / "src/main.rs").write_bytes((HERE / "probe.rs").read_bytes())
    env = dict(os.environ, RUSTFLAGS="-C save-temps -C link-arg=-Wl,--unresolved-symbols=ignore-all", CARGO_TARGET_DIR=str(out / "target"))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "-q"], cwd=out, env=env, check=True,
                   stderr=subprocess.DEVNULL)


class Object:
    def __init__(self, path):
        self.raw = raw = path.read_bytes()
        shoff, = struct.unpack_from("<Q", raw, 40)
        _, count, names = struct.unpack_from("<HHH", raw, 58)
        self.heads = [struct.unpack_from("<IIQQQQIIQQ", raw, shoff + i * 64) for i in range(count)]
        self.names = [self.string(names, h[0]) for h in self.heads]
        self.symbols, self.relocations = [], dict()
        for h in self.heads:
            rows = range(h[4], h[4] + h[5], 24)
            if h[1] == 2:
                for at in rows:
                    name, info, _, index, value, size = struct.unpack_from("<IBBHQQ", raw, at)
                    self.symbols.append((self.string(h[6], name), info & 15, info >> 4, index, value, size))
            if h[1] == 4:
                found = [struct.unpack_from("<QQq", raw, at) for at in rows]
                self.relocations[h[7]] = [(o, info & 0xffffffff, info >> 32, a) for o, info, a in found]

    def string(self, section, offset):
        at = self.heads[section][4] + offset
        return self.raw[at:self.raw.index(b"\0", at)].decode()

    def body(self, section):
        h = self.heads[section]
        return self.raw[h[4]:h[4] + h[5]]


class Node:
    def __init__(self):
        self.raw = raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        if digest(raw) != SHA:
            raise ValueError("target SHA-256 mismatch")
        self.parts = [s for s in sections(raw) if s["address"]]
        self.ends = dict((f["start"], f["end"]) for f in fde_extents(raw)[1] if f["section"] == ".text")
        rela, = [s for s in self.parts if s["name"] == ".rela.dyn"]
        self.relative = dict()
        for at in range(rela["offset"], rela["offset"] + rela["size"], 24):
            o, info, a = struct.unpack_from("<QQq", raw, at)
            if info == 8:
                self.relative[o] = a

    def read(self, va, size):
        for s in self.parts:
            if va in range(s["address"], s["address"] + s["size"]):
                at = s["offset"] + va - s["address"]
                return self.raw[at:at + size]
        raise ValueError("unmapped " + hex(va))
