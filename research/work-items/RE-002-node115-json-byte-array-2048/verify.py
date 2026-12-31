"""RE-002 #11389: serde_json 1.0.152 deserialize_bytes for serde_bytes::ByteArrayVisitor<2048>, 0x3fd2880 of node #115.

  verify.py               --self-test plus static context checks (default)
  verify.py --check       committed body against the target FDE, every relocation resolved
  verify.py --self-test   --check, one-bit corruption controls, direct-call destination checks and context
  verify.py --rebuild     two clean offline cargo builds (rustc 1.95.0), each under an empty CARGO_HOME, both
                          equal to the committed outputs, plus unwind comparison and three source negative controls
  verify.py --write       rebuild and write bodies.bin and records.json

All crates come from repo-vendored trees (`src/global-constants/vendor`, `src/node-runtime/vendor`,
`RE-008-alt-state-type-decoders/harness/state/serde_bytes`, and `RE-002-node115-json-pair-set/harness/jem_alloc`).
The program is never linked or executed. The target is parsed as data and never executed.
The body stays unlinked: destinations are checked, not placed.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAIR = ROOT / "research/work-items/RE-002-node115-json-pair-set"
spec = importlib.util.spec_from_file_location("pair_set", PAIR / "verify.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
v = pair.v
fp = v.fp
from unwind_compare_115 import Object, cause, load_target  # noqa: E402

TRIPLE = "x86_64-unknown-linux-gnu"
VA = 0x3FD2880
LEN = 1089

# Stands in for the linker: it keeps the final post-ThinLTO objects and links nothing.
KEEP = """#!/bin/sh
for a; do case "$a" in *.rcgu.o) cp "$a" "$KEEP/" ;; esac; done
"""

WINDOW = dict(
    va=VA,
    symbol=r"7StrRead\w+17deserialize_bytes\w+16ByteArrayVisitorKj800_",
    callees={
        r"7StrReadE10peek_error": 0x3EF1A90,
        r"9SliceRead\w+13parse_str_raw": 0x5C56F10,
        r"^memset$": "memset",
        r"9SeqAccess\w+16has_next_element": 0x3F4CB30,
        r"11PhantomDatahE\w+15DeserializeSeed11deserialize": 0x3F86140,
        r"^memcpy$": "memcpy",
        r"7StrReadE7end_seq": 0x3EF3560,
        r"^_rjem_sdallocx$": 0x635DE30,
        r"14invalid_length": 0x45A8F80,
        r"13drop_in_place\w+2io5error5ErrorE": 0x3F38B20,
        r"5Error12fix_position": 0x4671240,
        r"17peek_invalid_type": 0x3EF2AB0,
        r"24panic_const_add_overflow$": 0x1681DA0,
        r"24panic_const_sub_overflow$": 0x1681E40,
        r"13drop_in_place\w+6ResultI\w+6OptionhE\w+5ErrorE": 0x3F1B6D0,
        r"^_Unwind_Resume$": fp.UNWIND_RESUME,
        r"16panic_in_cleanup": 0x1680CAB,
    },
)


def document(recs, blob):
    """The shared record with the settings of this packet's offline cargo build."""
    return dict(
        pair.DOCUMENT(recs, blob),
        flags=[
            "cargo build --release --offline --locked --target " + TRIPLE,
            *fp.FLAGS[:3],
            "-Csymbol-mangling-version=v0",
            "-Awarnings",
            "-Clto=thin",
            "-Ccodegen-units=2",
        ],
    )


v.HERE = HERE
v.WINDOWS = [WINDOW]
v.ALSO = []
v.document = document
v.BITS = [(0, 0), (0x42, 3), (0x101, 1), (0x1B0, 5), (0x240, 2), (0x2C0, 4), (0x360, 7), (0x410, 6)]


def build(extra_flags=(), check_unwind=True):
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        keep = scratch / "keep"
        keep.mkdir()
        (keep / "linker").write_text(KEEP)
        (keep / "linker").chmod(0o755)
        flags = [
            f"-Clinker={keep}/linker",
            "-Csymbol-mangling-version=v0",
            "-Awarnings",
            f"--remap-path-prefix={ROOT}=/w",
            *extra_flags,
        ]
        env = dict(
            os.environ,
            CARGO_HOME=str(scratch / "home"),
            CARGO_TARGET_DIR=str(scratch / "target"),
            CARGO_NET_OFFLINE="true",
            KEEP=str(keep),
            CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags),
        )
        r = subprocess.run(
            ["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", TRIPLE],
            cwd=HERE / "harness/app",
            env=env,
            capture_output=True,
            text=True,
        )
        fp.check(r.returncode == 0, "cargo failed: " + r.stderr[-1500:])
        fp.check(not (scratch / "home/registry").exists(), "a registry crate was used")
        objs = [o.read_bytes() for o in sorted(keep.glob("bytearray_2048-*.rcgu.o"))]
        funcs = [
            f
            for o in objs
            if o.startswith(b"\x7fELF")
            for f in v.named(fp.Obj(o)).functions()
            if "17deserialize_bytes" in f[0] and "16ByteArrayVisitor" in f[0]
        ]
        if check_unwind:
            result = fp.pick(funcs, WINDOW)
            frames = []
            for o in objs:
                if not o.startswith(b"\x7fELF"):
                    continue
                obj = Object(o)
                for names, sec, start, size in obj.functions():
                    if result[0] in names:
                        frames.append(obj.frame(sec, start))
            frame, = frames
            status = cause(frame, load_target().frame(VA))
            fp.check(status in ("equal", "padding"), "unwind: " + status)
            print("Unwind comparison", status)
            return result
        fp.check(len(funcs) == 1, f"expected 1 deserialize_bytes control function, got {len(funcs)}")
        return funcs[0]


def recompile(t, write):
    for i in range(2):
        function = build()
        recs, blob = fp.records(t, [WINDOW], lambda _: function)
        doc = document(recs, blob)
        if write and i == 0:
            (HERE / "records.json").write_text(json.dumps(doc, indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(blob)
        old = json.loads((HERE / "records.json").read_text())
        fp.check(fp.stable(doc) == fp.stable(old), "record changed")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "compiled bytes changed")
        print("Offline build", i + 1, "matches the saved record")

    controls = [
        ("neg_width", ("--cfg", "neg_width")),
        ("neg_one_error_drop", ("--cfg", "neg_one_error_drop")),
        ("neg_cgu16", ("-Ccodegen-units=16",)),
    ]
    for label, extra in controls:
        _, code, fields = build(extra, check_unwind=False)
        if len(code) == LEN:
            diff = fp.compare(code, t.at(VA, LEN), fp.plain(fields))
            fp.check(not diff["relocation_qualified"], label + " unexpectedly matched")
            print("NEGATIVE", label, "non-relocation differences", diff["non_relocation_difference_offsets"])
        else:
            print("NEGATIVE", label, len(code), "bytes instead of", LEN)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    target = fp.Target()
    if args.write or args.rebuild:
        recompile(target, args.write)
    if args.check and not (args.self_test or args.rebuild or args.write):
        v.check(target)
        return
    v.self_test(target)
    from context import context

    print("Two direct calls use the _Unwind_Resume PLT exception to the FDE check")
    context(target, json.loads((HERE / "records.json").read_bytes())["records"][0], fp.check)


if __name__ == "__main__":
    main()
