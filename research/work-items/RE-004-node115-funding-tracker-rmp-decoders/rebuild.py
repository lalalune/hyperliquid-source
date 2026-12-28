"""RE-004: FundingTracker MessagePack visit_seq of node #115 (exchange), relocation-qualified.

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     rebuild harness/ (Cargo, rustc 1.95.0, ThinLTO, 16 CGUs) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body
  rebuild.py --controls    rebuild without each build change (needs cargo)

harness/ is the RE-004-node115-token-info-rmp-decoders harness with two build changes: hashbrown is built with its
allocator-api2 feature (allocator-api2 0.2.22 vendored under harness/vendor), so a table free skips size 0 as #115
does; and trackers.rs has one never-inlined consumer of BTreeSet<Perp> (perp_set_collect, a build device), which
makes rustc inline that set drop into visit_seq as #115 does. The FundingTracker type itself is unchanged. One compiled body is compared with the three #115 images of
the same function (one per monomorphic copy of the decoder); each resolves its own callees.
The bodies stay unlinked; data operands are read from #115 and checked, not placed.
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
    """cargo build --release --offline --locked; returns the functions of the post-ThinLTO objects."""
    with tempfile.TemporaryDirectory() as tmp:
        env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=FLAGS)
        cmd = ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--quiet", "--target", TRIPLE,
               "--manifest-path", str(harness / "Cargo.toml"), "--target-dir", tmp]
        subprocess.run(cmd, check=True, capture_output=True, env=env)
        objs = sorted((Path(tmp) / TRIPLE / "release" / "deps").glob("alt_state_decode_bin-*.o"))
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
SYM = r"8trackers.*14FundingTracker.*9visit_seq.*5value15SeqDeserializer"
WINDOWS = [dict(COMMON, va=va, symbol=SYM) for va in (0x1807140, 0x2f8b9d0, 0x47de710)]
NEGATIVES = [
    ("visit_seq body against the FundingTracker serde_json reader 0x1f228c0 (16,355 B)", dict(WINDOWS[0], va=0x1f228c0)),
    ("visit_seq body against the TokenInfo visit_seq 0x1805380", dict(WINDOWS[0], va=0x1805380)),
]


def controls():
    """Build harness variants in a temporary copy (vendor paths made absolute, no --locked) and report the
    compiled size of the FundingTracker visit_seq and its non-relocation byte differences against 0x1807140."""
    import re
    import shutil
    root = HERE.parents[2]
    t = fde_packet.Target()
    want = t.at(0x1807140, 3287)
    variants = [
        ("token-info harness (neither change)",
         HERE.parent / "RE-004-node115-token-info-rmp-decoders" / "harness", None),
        ("this harness without the hashbrown allocator-api2 feature", HERE / "harness",
         ("l/Cargo.toml", [(', "allocator-api2"]', ']')])),
        ("this harness without perp_set_collect", HERE / "harness",
         ("l/src/trackers.rs", [("    std::hint::black_box(perp_set_collect(std::hint::black_box(BTreeSet::new())));\n", ""),
                                ("pub fn perp_set_collect", "fn _removed_perp_set_collect")])),
    ]
    for label, src, edit in variants:
        with tempfile.TemporaryDirectory() as tmp:
            h = Path(tmp) / "h"
            shutil.copytree(src, h)
            toml = h / "Cargo.toml"
            toml.write_text(toml.read_text(encoding="utf-8").replace("../../../../src/", str(root / "src") + "/"), encoding="utf-8")
            if edit:
                f = h / edit[0]
                text = f.read_text(encoding="utf-8")
                for old, new in edit[1]:
                    fde_packet.check(text.count(old) == 1, "control edit applies: " + old)
                    text = text.replace(old, new)
                f.write_text(text, encoding="utf-8")
            env = dict(os.environ, CARGO_INCREMENTAL="0", CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUSTFLAGS=FLAGS)
            out = Path(tmp) / "t"
            subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--quiet", "--target", TRIPLE,
                            "--manifest-path", str(toml), "--target-dir", str(out)], check=True, capture_output=True, env=env)
            objs = sorted((out / TRIPLE / "release" / "deps").glob("alt_state_decode_bin-*.o"))
            fs = [f for o in objs for f in functions(fde_packet.Obj(o.read_bytes()))]
            name, body, rel = fde_packet.pick(fs, WINDOWS[0])
            masked = set(i for r in rel for i in range(r["offset"], r["offset"] + r["width"]))
            diff = sum(1 for i in range(min(len(body), len(want))) if i not in masked and body[i] != want[i])
            print(f"CONTROL {label}: {len(body)} B (target 3287 B), {diff} non-relocation byte differences in the common prefix")


if __name__ == "__main__":
    if sys.argv[1:] == ["--controls"]:
        controls()
        sys.exit(0)
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
