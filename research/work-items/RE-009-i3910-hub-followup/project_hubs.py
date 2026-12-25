"""Prepare the two source configurations in private copies of the hub probes."""
from pathlib import Path
import shutil
import sys

wi, name, trial = sys.argv[1:]
wi = Path(wi)
core = wi / "RE-009-node115-core-hub"
evm = wi / "RE-009-node115-evm-hub"


def change(src, old, new):
    if src.count(old) != 1:
        raise ValueError(old)
    return src.replace(old, new)


def core_profile():
    # Reuse the existing one-library/one-entrypoint probe and the real native handles.
    src = (core / "probe.rs").read_text()
    shutil.copytree(core / "db", evm / "db", dirs_exist_ok=True)
    if trial == "siblingcopycgu8":
        # Extra live handle-map consumer from the EVM probe for a negative profile.
        prev = (evm / "hub.rs").read_text()
        i, j = prev.index("    let copy:"), prev.index("    drop(hub);")
        src = change(src, "    drop(hub);", prev[i:j] + "    drop(hub);")
    if trial == "siblingcgu16dmod":
        # Separate library consumers exercise the same map, handle and owner types.
        handles = core / "handles.rs"
        handles.write_text(handles.read_text() + """
pub mod handles {
    use super::*;
    pub fn share_map(map:BTreeMap<RocksDbShard,Arc<Database>>) -> Arc<BTreeMap<RocksDbShard,Arc<Database>>> {
        Arc::new(map)
    }
    pub fn rebuild(hub:Hub<CoreHome>) -> Hub<CoreHome> {
        let dbs=hub.dbs.iter().map(|(s,db)| (*s,db.clone())).collect();
        Hub{home:hub.home,dbs}
    }
}
""")
    manifest = evm / "Cargo.toml"
    manifest.write_text(change(manifest.read_text(), 'name = "evm-hub"\npath = "main.rs"',
                               'name = "core-hub"\npath = "main.rs"'))
    (evm / "hub.rs").write_text(change(src, "fn main() {", "pub fn run() {"))


def evm_profile():
    if trial in ("lmemsortpair", "lmemsortpairzip"):
        # A second stable sort of two-word elements keeps the shared capacity context.
        f = evm / "hub.rs"
        src = change(f.read_text(), "pub fn run() {",
                     "pub fn run() { black_box(<[(usize, usize)]>::sort as fn(&mut [(usize, usize)]));")
        if trial == "lmemsortpairzip":
            # The existing map copy checks Arc identity. Iterate over keys and
            # values separately in key order to instantiate the zip traversal.
            src = change(src, "hub.dbs.iter().map(|(s, db)| (*s, db.clone())).collect();",
                         "hub.dbs.keys().copied().zip(hub.dbs.values().cloned()).collect();")
        f.write_text(src)
    if trial == "retalign":
        # Wrong return ABI. The negative control has the expected fold length.
        f = evm / "hub.rs"
        src = change(f.read_text(), "#[inline(never)]\nfn open",
                     "#[repr(align(16))]\nstruct Aligned(Database);\n#[inline(never)]\nfn open")
        src = change(src, ") -> Database {", ") -> Aligned {")
        src = change(src, "    Database {\n        db,", "    Aligned(Database {\n        db,")
        src = change(src, "owner: Some(owner),\n    }", "owner: Some(owner),\n    })")
        src = change(src, "Arc::new(open(&input, s, cache))", "Arc::new(open(&input, s, cache).0)")
        f.write_text(src)


if trial == "baseline":
    pass
elif name == "core-hub" and trial in ("siblingcopycgu8", "siblingcgu16", "siblingcgu16dmod"):
    core_profile()
elif name == "evm-hub" and trial in ("retalign", "lmem", "lmemsortpair", "lmemsortpairzip", "lmemlxipsccp", "lmemlinline275"):
    evm_profile()
else:
    raise ValueError((name, trial))
