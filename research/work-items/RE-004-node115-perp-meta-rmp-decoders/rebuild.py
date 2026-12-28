"""RE-004: PerpMeta MessagePack decoders of node #115 (exchange), relocation-qualified.

  rebuild.py --check       compare the committed bodies with the target FDEs and resolve every relocation
  rebuild.py --rebuild     rebuild harness/ (Cargo, rustc 1.95.0, ThinLTO, 16 CGUs) and require identical output
  rebuild.py --write       --rebuild, then write bodies.bin and records.json
  rebuild.py --negatives   controls that must not match, and a corrupted body
  rebuild.py --controls    rebuild without each harness change (needs cargo)

harness/ is the RE-004-node115-token-info-rmp-decoders harness with two type changes read from #115:
MarginTableSerde.collateral_token is Option<Token> (the map row is 72 bytes in the #115 visit_seq, 64 with Token),
and Pdi wraps u64, not usize (in #115 the pdi and collateral_token reads call one rmp any_num instance).
The visit_seq body is compared with 0x18039c0; the any_inner body with its two #115 images 0x30e94a0 and
0x4be2cc0. The bodies stay unlinked; data operands are read from #115 and checked, not placed.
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


def operand(obj, code, sym, add):
    """fde_packet.Obj.operand, except that a size-0 symbol in a mergeable constant section (SHF_MERGE without
    SHF_STRINGS, e.g. .rodata.cst16 holding the LCPI field-name constants) covers one entry of sh_entsize bytes,
    not the rest of the section, whose other constants the linker places elsewhere."""
    d = obj.operand(code, sym, add)
    _, _, sec, value, size = sym
    if d and not size and 0 < sec < len(obj.sh):
        flags, entsize = obj.sh[sec][2], obj.sh[sec][9]
        if flags & 0x10 and not flags & 0x20 and entsize:
            fde_packet.check(not d["relocations"], "constant entry without relocations")
            d = dict(bytes=d["bytes"][:2 * entsize], relocations=[])
    return d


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
                         data=operand(obj, sec, sym, add) if k == fde_packet.PC32 else None)
                if k == fde_packet.PLT32 and not sym[0]:
                    r.update(symbol=secname(sym[2]) + "+" + hex(add + 4), addend=-4)
                rel.append(r)
        o = obj.sh[sec][4] + value
        yield name, obj.data[o:o + size], rel


COMMON = dict(lib="Cargo.toml", prog="b/src/main.rs", units=16, callees={})
SEQ = r"8trackers.*8PerpMeta.*9visit_seq.*5value15SeqDeserializer"
ANY = r"9any_inner.*8trackers.*8PerpMeta.*9___Visitor"
WINDOWS = [dict(COMMON, va=0x18039c0, symbol=SEQ)] + [dict(COMMON, va=va, symbol=ANY) for va in (0x30e94a0, 0x4be2cc0)]
NEGATIVES = [
    ("visit_seq body against the PerpMeta visit_seq variant 0x2f88180 (1,485 B)", dict(WINDOWS[0], va=0x2f88180)),
    ("visit_seq body against the PerpMeta visit_seq variant 0x47dad40 (1,735 B)", dict(WINDOWS[0], va=0x47dad40)),
    ("any_inner body against the PerpMeta any_inner variant 0x1c3a7f0 (10,745 B)", dict(WINDOWS[1], va=0x1c3a7f0)),
]

def controls():
    """Build harness variants in a temporary copy (vendor paths made absolute, no --locked) and report the
    compiled size of the FundingTracker visit_seq and its non-relocation byte differences against 0x1807140."""
    import re
    import shutil
    root = HERE.parents[2]
    t = fde_packet.Target()
    variants = [
        ("token-info harness (neither change)",
         HERE.parent / "RE-004-node115-token-info-rmp-decoders" / "harness", None),
        ("this harness with collateral_token: Token", HERE / "harness",
         ("l/src/trackers.rs", [("pub collateral_token: Option<Token>,", "pub collateral_token: Token,")])),
        ("this harness with Pdi(usize)", HERE / "harness",
         ("l/src/trackers.rs", [("pub struct Pdi(pub u64);", "pub struct Pdi(pub usize);")])),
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
            for w in WINDOWS[:2]:  # visit_seq and the first any_inner image
                n = t.ends[w["va"]] - w["va"]
                want = t.at(w["va"], n)
                name, body, rel = fde_packet.pick(fs, w)
                masked = set(i for r in rel for i in range(r["offset"], r["offset"] + r["width"]))
                diff = sum(1 for i in range(min(len(body), n)) if i not in masked and body[i] != want[i])
                verdict = "size differs"
                if len(body) == n:
                    try:
                        fde_packet.resolve(t, w, rel, want)
                        verdict = "relocations resolve"
                    except SystemExit as e:
                        verdict = "relocations do not resolve: " + str(e)
                print("CONTROL %s: %s compiled %d B (target %d B), %d non-relocation byte differences in the common prefix, %s"
                      % (label, hex(w["va"]), len(body), n, diff, verdict))


if __name__ == "__main__":
    if sys.argv[1:] == ["--controls"]:
        controls()
        sys.exit(0)
    fde_packet.main(__doc__, HERE, WINDOWS, NEGATIVES, build)
