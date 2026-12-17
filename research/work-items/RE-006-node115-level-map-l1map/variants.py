"""MIT. RE-006 level-map: rebuild the variant probe under one-edit source changes (negative results).

  python3 research/work-items/RE-006-node115-level-map-l1map/variants.py [NAME ...]   cargo +1.95.0

Each run copies variant/ to a fresh temp crate, applies one edit to mymap.rs (or Cargo.toml), builds
with --locked and prints the structural/exact diff lines of the best entry and or_default bodies.
"""
import glob
import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
spec = importlib.util.spec_from_file_location("chk", HERE / "check.py")
chk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(chk)
v = chk.v
Q = "\x27"
OK = "                Ok(idx) => Entry::Occupied(OccupiedEntry::Small { map: rows, idx }),\n"
ER = "                Err(idx) => Entry::Vacant(VacantEntry::Small { map: rows, idx, key }),\n"
BV = "                btree_map::Entry::Vacant(entry) => Entry::Vacant(VacantEntry::Large(entry)),\n"
BO = "                btree_map::Entry::Occupied(entry) => Entry::Occupied(OccupiedEntry::Large(entry)),\n"
IS = "            Self::Small { map, idx } => &mut map.get_mut(idx).expect(\"Out of bounds access\").1,\n"
IL = "            Self::Large(entry) => entry.into_mut(),\n"
OS = "    Small {\n        map: &" + Q + "a mut VecDeque<(K, V)>,\n        idx: usize,\n    },\n"
OL = "    Large(btree_map::OccupiedEntry<" + Q + "a, K, V>),\n"
DO = "            Self::Occupied(entry) => entry.into_mut(),\n"
DV = "            Self::Vacant(entry) => entry.insert_entry(V::default()).into_mut(),\n"
EDITS = {
    "swap_arms": ("mymap.rs", OK + ER, ER + OK),
    "unwrap": ("mymap.rs", "position.expect(\"compact map was searched\")", "position.unwrap()"),
    "btree_swap": ("mymap.rs", BV + BO, BO + BV),
    "cond_order": ("mymap.rs", "if position.is_err() && rows.len() >= Self::ENTRY_LIMIT",
                   "if rows.len() >= Self::ENTRY_LIMIT && position.is_err()"),
    "into_swap": ("mymap.rs", IS + IL, IL + IS),
    "occ_decl": ("mymap.rs", "pub enum OccupiedEntry<" + Q + "a, K, V> {\n" + OS + OL + "}\n",
                 "pub enum OccupiedEntry<" + Q + "a, K, V> {\n" + OL + OS + "}\n"),
    "ord_swap": ("mymap.rs", DO + DV, DV + DO),
    "ord_with": ("mymap.rs", DO + DV, DO + "            Self::Vacant(entry) => entry.insert(V::default()),\n"),
    "im_index": ("mymap.rs", IS, "            Self::Small { map, idx } => &mut map[idx].1,\n"),
    "cgu256": ("Cargo.toml", "overflow-checks = true\n",
               "overflow-checks = true\n\n[profile.release.package.foundation-map-replay]\ncodegen-units = 256\n"),
}


def run(name):
    tmp = Path(tempfile.mkdtemp(prefix="re006-lvvar-"))
    crate = tmp / "crate"
    shutil.copytree(HERE / "variant", crate)
    toml = (crate / "Cargo.toml").read_text().replace("../../../../src", str(ROOT / "src"))
    (crate / "Cargo.toml").write_text(toml)
    if name != "none":
        fname, old, new = EDITS[name]
        text = (crate / fname).read_text()
        assert text.count(old) == 1, (name, text.count(old))
        (crate / fname).write_text(text.replace(old, new))
    env = dict(os.environ, CARGO_TARGET_DIR=str(tmp / "t"))
    subprocess.run(["cargo", "+1.95.0", "rustc", "--bin", "map-probe", "--release", "--locked", "--",
                    "--emit=obj,link", "-C", "save-temps"], cwd=crate, env=env, check=True, capture_output=True)
    data, text, ends = v.census.load_target()
    out = []
    for key, (label, pat) in chk.TARGETS.items():
        a = int(key, 16)
        tgt = v.census.tbytes(data, text, a, ends[a])
        best = None
        for p in sorted(glob.glob(str(tmp / "t/release/deps/*.rcgu.o"))):
            raw = open(p, "rb").read()
            if raw[:4] != b"\x7fELF":
                continue
            for syms, body, rels in v.census.object_functions(raw):
                if any(pat in s and "mymap" in s for s in syms):
                    c = chk.compare(tgt, body)
                    if best is None or c["structural_diff_lines"] < best[0]["structural_diff_lines"]:
                        best = (c, len(body))
        c, size = best
        out.append("%s %d B structural %d exact %d" % (key, size, c["structural_diff_lines"], c["exact_normalized_diff_lines"]))
    shutil.rmtree(tmp)
    print(name, " | ".join(out), flush=True)


if __name__ == "__main__":
    for n in sys.argv[1:] or ["none", *EDITS]:
        run(n)
