# SPDX-License-Identifier: MIT
"""Build the two original probes, or a second pair with concrete owners."""
from importlib.util import module_from_spec, spec_from_file_location
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
SOURCES = HERE.parent
PACKETS = ("gossip-rpc", "nv-reader")
LAYOUT = SOURCES / "RE-012-node115-runtime-high-rpc-reply/model/src/lib.rs"


def load(name):
    path = SOURCES / ("RE-009-i3910-storage-dec25-" + name) / "verify.py"
    spec = spec_from_file_location(name, path)
    v = module_from_spec(spec)
    spec.loader.exec_module(v)
    return v


def replace(text, before, after):
    if text.count(before) != 1:
        raise ValueError(f"expected one occurrence of {before!r}")
    return text.replace(before, after)


def types():
    src = LAYOUT.read_text(encoding="utf-8")
    return src[src.index("pub type Bytes"):src.index("pub enum ClientError")]


def rpc(text):
    text = text[:text.index("pub struct A(")] + types() + text[text.index("#[derive(Clone, Copy)]"):]
    text = text[:text.index("pub enum Peers")] + """
pub type Peers = L1Map<Ipv4Addr, (u64, bool)>;
""" + (HERE / "error.rs").read_text(encoding="utf-8") + """
use ClientBlocksError as BlocksError;
pub enum Reply {
    Blocks(Result<Vec<Split>, BlocksError>),
    Peers(Peers),
    Status(Status),
}
""" + text[text.index("#[repr(C)]\npub struct Record"):]
    text = replace(text, "Peers::Tree(", "Peers::Large(")
    text = replace(text, "BlocksError::E0(a, b)",
                   "BlocksError::InvalidRange { start_round: Round(a), end_round: Round(b) }")
    # Keep an actual consuming iterator in the same link as the peer map drop.
    return text + """
#[inline(never)]
pub fn drain(m: BTreeMap<Ipv4Addr, (u64, bool)>, visit: fn((Ipv4Addr, (u64, bool)))) {
    for pair in m {
        visit(pair)
    }
}
"""


def reader(text):
    # Keep the old decoder as a stand-in. The sample supplies the two owner
    # shapes at its output boundary. No sample or decoder is run.
    layout = types().split("pub struct Split")[0]
    text = (text[:text.index("pub struct A(")] + "use std::collections::{BTreeMap, VecDeque};\n"
            + layout + text[text.index("#[derive(Clone)]"):])
    text = replace(text, "Block(Arc<A>, Option<Arc<B>>), Tx(Arc<C>)",
                   "Block(Arc<Body>, Option<Arc<Vec<Row>>>), Tx(Bytes)")
    text = replace(text, "C(black_box(Box::new(|| ())), 1, 2)", "black_box(Vec::new())")
    text = replace(text, "Self::Block(Arc::new(A(black_box(Box::new(|| ())))), black_box(None::<Arc<B>>))",
                   "Self::Block(Arc::new(empty()), black_box(None))")
    return text + """
fn empty() -> Body {
    let qc = Qc { signatures: L1Map::Small(VecDeque::new()), rounds: [0; 5], block: [0; 32] };
    let header = Header { transactions: Vec::new(), parent: Parent::Qc(qc), fixed: [0; 13] };
    Body { header, certified: None }
}
"""


def integrate(graph, name):
    src = graph / "node"
    messages = src / "messages.rs"
    if name == "nv-reader":
        messages.write_text(reader(messages.read_text(encoding="utf-8")), encoding="utf-8")
        return
    messages.write_text(rpc(messages.read_text(encoding="utf-8")), encoding="utf-8")
    manifest = graph / "Cargo.toml"
    manifest.write_text(replace(manifest.read_text(encoding="utf-8"), "[profile.release.package.node]\ncodegen-units = 3",
                                "[profile.release.package.node]\ncodegen-units = 5"), encoding="utf-8")
    lib = src / "lib.rs"
    # A second writer keeps the shared body out of write_timed. This only
    # retains the address of a future, without constructing a connection.
    lib.write_text(replace(lib.read_text(encoding="utf-8"), "table::keep();", """table::keep();
    black_box(messages::drain as *const ());
    black_box(raw_write as *const ());""") + """
fn raw_write(s: &mut Stream, data: &[u8]) -> [*const (); 2] {
    roots(&s.write_raw(data))
}
""", encoding="utf-8")


def build(v, folder, model):
    folder.mkdir(parents=True)
    graph = folder / "harness"
    shutil.copytree(v.PACKET / "harness", graph, ignore=shutil.ignore_patterns("target"))
    if model:
        integrate(graph, v.CRATE)
    for path in graph.rglob("Cargo.toml"):
        text = path.read_text(encoding="utf-8")
        for top in ("src", "research"):
            for up in (5, 4):
                text = text.replace('path = "' + "../" * up + top + "/",
                                    'path = "' + (ROOT / top).as_posix() + "/")
        path.write_text(text, encoding="utf-8")
    if "registry+" in (graph / "Cargo.lock").read_text(encoding="utf-8"):
        raise ValueError("non-local cargo input")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("CARGO_PROFILE", "CARGO_ENCODED"))}
    env.update(CARGO_HOME=str(folder / "home"), CARGO_NET_OFFLINE="true",
               CARGO_INCREMENTAL="0", RUSTFLAGS=v.RUSTFLAGS)
    arch = "x86_64-unknown-linux-gnu"
    target = folder / "target"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
                    "--manifest-path", str(graph / "Cargo.toml"), "--features", "",
                    "--target", arch, "--target-dir", str(target), "--message-format", "short"],
                   check=True, env=env)
    return v.Elf(target / arch / "release" / v.CRATE)
