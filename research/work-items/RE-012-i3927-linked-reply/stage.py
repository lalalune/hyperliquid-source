# SPDX-License-Identifier: MIT
"""Use the RPC graph and the vendored writer. Only a private copy changes."""
from pathlib import Path
import re
import shutil
import sys
import tomllib

HERE = Path(__file__).resolve().parent
W = HERE.parent
ROOT = HERE.parents[2]
OWNER = W / "RE-012-i3927-gossip-reader-callees"
WRITER = W / "RE-012-node115-node-runtime-rejection-task/probe"
OLD = W / "RE-012-i3927-rpc-reply"
sys.path.insert(0, str(OWNER))
import build as caller  # noqa: E402


def need(ok, msg):
    if not ok:
        raise ValueError(msg)


def one(text, old, new):
    need(text.count(old) == 1, f"source anchor {old[:50]!r}")
    return text.replace(old, new)


def prepare(out, v):
    """Both compilations use the same declarations, lock and dependencies."""
    g = out / "harness"
    shutil.copytree(v.PACKET / "harness", g, ignore=shutil.ignore_patterns("target"))
    caller.integrate(g, v.CRATE)
    for manifest in g.rglob("Cargo.toml"):
        text = manifest.read_text()
        for path in ("src", "research"):
            for count in (5, 4):
                text = text.replace('path = "' + "../" * count + path + "/",
                                    'path = "' + (ROOT / path).as_posix() + "/")
        manifest.write_text(text)
    node = g / "node"
    config = node / "Cargo.toml"
    config.write_text(config.read_text() + f"""
base = {{ path = "{WRITER / 'base'}" }}
serde = {{ version = "=1.0.229", features = ["derive"] }}
""")
    deps = tomllib.loads((WRITER / "Cargo.toml").read_text())["patch"]["crates-io"]
    lines = []
    for name in ("serde", "serde_core", "serde_json", "serde_derive", "memchr", "itoa"):
        path = (WRITER / deps[name]["path"]).resolve()
        need(path.is_relative_to(ROOT / "src"), "non-vendored dependency")
        lines.append(f'{name} = {{ path = "{path}" }}')
    config = g / "Cargo.toml"
    anchor = "[profile.release.package.node]"
    config.write_text(one(config.read_text(), anchor, "\n".join([*lines, anchor])))
    shutil.copyfile(HERE / "Cargo.lock", g / "Cargo.lock")
    packages = tomllib.loads((g / "Cargo.lock").read_text())["package"]
    need(len(packages) == 82 and all("source" not in p for p in packages), "lock graph")

    # Reuse the preceding six external call boundaries in their original
    # order. No supplementary serialization or socket probe is executed.
    prior = (OLD / "model.rs").read_text()
    calls = prior[prior.index("macro_rules! delegate"):prior.index("impl Context {")]
    calls = calls.replace("&mut Counter", "&mut Rate").replace("Vec<Client>", "Vec<Split>")
    path = node / "messages.rs"
    text = path.read_text()
    first = text.index("pub struct Log(")
    last = text.index("impl Decode for Request")
    path.write_text(text[:first] + (HERE / "linked.rs").read_text() + "\n" + calls + text[last:])
    lib = node / "lib.rs"
    text = lib.read_text()
    need(text.count(".record(") == 4, "two writers and their retained users")
    text = text.replace(".record(", ".append(")
    lib.write_text(one(text, "table::keep();", """table::keep();
    black_box([std::ptr::drop_in_place::<messages::Rate> as *const (),
               std::ptr::drop_in_place::<messages::Log> as *const ()]);
    black_box([messages::failed_at as *const (), messages::served_at as *const ()]);
    black_box(messages::listener_charge as *const ());"""))
    return g


def forward(graph, name):
    """Keep the external implementation and the inline shim distinct."""
    need(re.fullmatch(r"_ZN4node8messages7Context5reply17h[0-9a-f]{16}E", name),
         "unexpected dispatcher symbol")
    node = graph / "node"
    p = node / "messages.rs"
    text = p.read_text()
    a, b = text.index("impl Context {"), text.index("// Keep a second user")
    # The two codegen runs use the same rustc, target, field types and order.
    # This link is inspected only. The external delegates have no definitions.
    p.write_text(text[:a] + """impl Context {
    #[inline(always)]
    pub fn respond(&self, ip: Ipv4Addr, request: Request) -> Reply {
        unsafe extern "Rust" {
            #[link_name = "SYMBOL"]
            fn linked_reply(context: &Context, ip: Ipv4Addr, request: Request) -> Reply;
        }
        unsafe { linked_reply(self, ip, request) }
    }
}
""".replace("SYMBOL", name) + text[b:])
    lib = node / "lib.rs"
    lib.write_text(one(lib.read_text(), "context.reply(", "context.respond("))
