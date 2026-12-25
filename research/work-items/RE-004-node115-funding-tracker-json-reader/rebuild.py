"""RE-004: FundingTracker serde_json reader of node #115 (risk), relocation-qualified.

  rebuild.py --check       compare the committed body with the target FDE and resolve every relocation
  rebuild.py --rebuild     rebuild harness/ (Cargo, rustc 1.95.0, ThinLTO, 16 CGUs) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body
  rebuild.py --controls    rebuild the unmodified RE-001-node115-state-json-readers harness (needs cargo)

harness/ is the RE-001-node115-state-json-readers library with one added line in exercise_all:
walk_set::<exch::Perp>, a second never-inlined by-value user of BTreeSet<Perp> (a build device); it gives
the first-band reader 0x1f228c0. harness-second/ is the RE-001-node115-vendored-p05-json-access library with
the same added line, built with its feature second (two never-inlined users of drop_in_place::<io::Error>);
it gives the second-band reader 0x40d5a00.
The body stays unlinked; data operands are read from #115 and checked, not placed.
"""
from pathlib import Path
import os
import subprocess
import sys
import struct
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-005-node115-serialization-vec-writer-twins"))
import fde_packet  # noqa: E402

TRIPLE = "x86_64-unknown-linux-gnu"
FLAGS = "-C save-temps -C symbol-mangling-version=v0 -C linker=true"


def build(harness, w):
    """cargo build --release --offline --locked; returns the functions of the post-ThinLTO objects.
    A window with cfg ["second"] builds harness-second/ with its feature second instead."""
    second = "second" in w.get("cfg", []) if w else False
    if second and harness == HERE / "harness":
        harness = HERE / "harness-second"
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=FLAGS)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--target", TRIPLE,
               "--manifest-path", str(harness / "Cargo.toml"), "--target-dir", tmp]
        if second:
            cmd += ["--features", "second"]
        subprocess.run(cmd, check=True, capture_output=True, env=env)
        objs = sorted((Path(tmp) / TRIPLE / "release" / "deps").glob("p05_json_bin-*.o" if second else "alt_state_decode_bin-*.o"))
        return [f for o in objs for f in functions(fde_packet.Obj(o.read_bytes()))]


def functions(obj):
    """fde_packet.Obj.functions, except that a PLT32 call to an internal function of the same object, which is
    relocated against the own section symbol of that function, is named by that section (.text.SYMBOL) with the
    usual -4 addend, so distinct callees stay distinct."""
    shstr = obj.sh[struct.unpack_from("<H", obj.data, 62)[0]][4]

    def secname(i):
        n = shstr + obj.sh[i][0]
        return obj.data[n:obj.data.index(bytes(1), n)].decode()

    for name, kind, sec, value, size in obj.syms:
        if kind != 2 or not 0 < sec < len(obj.sh) or not size:
            continue
        rel = []
        for off, info, add in obj.rel.get(sec, []):
            if value <= off < value + size:
                sym, k = obj.syms[info >> 32], info & 0xffffffff
                r = dict(offset=off - value, width=4, kind=k, addend=add, symbol=sym[0] or "section",
                         data=obj.operand(sec, sym, add) if k == fde_packet.PC32 else None)
                if k == fde_packet.PLT32 and not sym[0]:
                    r.update(symbol=secname(sym[2]) + "+" + hex(add + 4), addend=-4)
                rel.append(r)
        o = obj.sh[sec][4] + value
        yield name, obj.data[o:o + size], rel


COMMON = dict(lib="Cargo.toml", prog="b/src/main.rs", units=16, callees={})
SYM = r"18deserialize_struct.*8trackers.*14FundingTracker.*9___Visitor"
WINDOWS = [dict(COMMON, va=0x1f228c0, symbol=SYM), dict(COMMON, va=0x40d5a00, symbol=SYM, cfg=["second"])]
NEGATIVES = [
    ("first-band body against the second-band image 0x40d5a00 (16,387 B)", dict(WINDOWS[0], va=0x40d5a00)),
    ("second-band body against the first-band image 0x1f228c0 (16,355 B)", dict(WINDOWS[1], va=0x1f228c0)),
]


def controls():
    """Build the two unmodified source harnesses (without the walk_set::<exch::Perp> line) and report the compiled
    size of the FundingTracker reader and its non-relocation byte differences against the #115 image."""
    import re
    t = fde_packet.Target()
    for w, src in ((WINDOWS[0], "RE-001-node115-state-json-readers"), (WINDOWS[1], "RE-001-node115-vendored-p05-json-access")):
        va = w["va"]
        n = t.ends[va] - va
        fs = build(HERE.parent / src / "harness", w)
        hit = [f for f in fs if re.search(SYM, f[0])]
        fde_packet.check(len(hit) == 1, "one compiled FundingTracker reader")
        name, b, rel = hit[0]
        note = ""
        if len(b) == n:
            c = fde_packet.compare(b, t.at(va, n), fde_packet.plain(rel))
            note = f", {len(c['non_relocation_difference_offsets'])} non-relocation bytes differ"
        feat = " --features second" if w.get("cfg") else ""
        print(f"CONTROL unmodified {src} harness{feat}: 0x{va:x} compiled {len(b)} B (target {n} B){note}")


if __name__ == "__main__":
    if sys.argv[1:] == ["--controls"]:
        controls()
    else:
        fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
