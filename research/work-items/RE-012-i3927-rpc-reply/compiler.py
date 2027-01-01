# SPDX-License-Identifier: MIT
"""Stage the cache probe's locked graph. Compile the reply into an object only."""
from pathlib import Path
import os
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
CACHE = HERE.parent / "RE-012-node115-client-cache-map/probe"
CARGO = ["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline",
         "--quiet", "-p", "node", "--lib", "--", "-Ccodegen-units=1", "--emit=obj"]


def build(tmp):
    graph = tmp / "probe"
    shutil.copytree(CACHE, graph)
    manifest = graph / "Cargo.toml"
    manifest.write_text(manifest.read_text().replace("../../../../src/", str(HERE.parents[2] / "src") + "/"))
    # Mirror the existing last accessor at the other end of the map.
    base = graph / "base/src/l1_map/mod.rs"
    text = base.read_text()
    last = text[text.index("    pub fn last("):text.index("    pub fn clear(")]
    base.write_text(text.replace(last, last.replace("last", "first").replace("back()", "front()") + last))
    src = graph / "node/src"
    shutil.copyfile(HERE / "model.rs", src / "model.rs")
    lib = src / "lib.rs"
    lib.write_text(lib.read_text().replace("pub mod maps;", "pub mod model;"))
    subprocess.run(CARGO, cwd=graph, check=True, env={**os.environ,
                   "CARGO_TARGET_DIR": str(tmp / "target"), "CARGO_PROFILE_RELEASE_LTO": "false"})
    obj, = sorted((tmp / "target/release/deps").glob("node-*.o"))
    return obj.read_bytes()
