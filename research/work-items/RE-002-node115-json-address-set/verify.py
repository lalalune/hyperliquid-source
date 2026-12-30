"""Node #115 JSON address set at 0x3fbf8d0. Run from the repository root."""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True
HERE = Path(__file__).resolve().parent
ROOT = Path.cwd().resolve()
PAIR = ROOT / "research/work-items/RE-002-node115-json-pair-set"
spec = importlib.util.spec_from_file_location("pair_set", PAIR / "verify.py")
pair = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pair)
v = pair.v
fp = v.fp
from unwind_compare_115 import Object, cause, load_target  # noqa: E402

VA = 0x3FBF8D0
WINDOW = dict(va=VA, symbol=r"7StrRead\w+15deserialize_seq\w+8BTreeSetpE\w+10SeqVisitor\w+7AddressE",
              callees={
                  r"7StrReadE10peek_error": 0x3ef1a90, r"9SeqAccess\w+16has_next_element": 0x3f4cb30,
                  r"3Key\w+11Deserialize11deserialize": 0x3d41ee0, r"7StrReadE7end_seq": 0x3ef3560,
                  r"17peek_invalid_type": 0x3ef2ab0, r"5Error12fix_position": 0x4671240,
                  r"11VacantEntry\w+7Address\w+12insert_entry": 0x370c720,
                  r"8BTreeMap\w+7Address\w+4Drop4drop": 0x392ea10,
                  r"13drop_in_place\w+2io5error5ErrorE": 0x3f38b20,
                  r"13drop_in_place\w+6ResultI\w+8BTreeSet\w+7AddressE": 0x3f2c960,
                  r"16panic_in_cleanup": 0x1680cab, r"24panic_const_add_overflow$": 0x1681da0,
                  r"24panic_const_sub_overflow$": 0x1681e40, r"^_rjem_sdallocx$": 0x635de30,
                  r"^memcmp$": "memcmp", r"^_Unwind_Resume$": fp.UNWIND_RESUME})
v.HERE, v.WINDOWS = HERE, [WINDOW]
v.BITS = [(0, 0), (0x7a, 4), (0x145, 1), (0x193, 3), (0x201, 0), (0x223, 2), (0x2f0, 7), (0x45f, 5)]


def _strict_object_pairs_213_2104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def build(control=""):
    """Use the locked sibling build, including its allocation model and secondary callers."""
    with tempfile.TemporaryDirectory() as tmp:
        scratch = Path(tmp)
        app = PAIR / "harness/app"
        main = app / "src/main.rs"
        template = main.read_text()
        fp.check(template.count("BTreeSet<(u8, u64)>") == 2, "pair harness changed")
        source = template.replace("BTreeSet<(u8, u64)>", "BTreeSet<Address>")
        (scratch / "main.rs").write_text(source + "\n" + (HERE / "address.rs").read_text())
        flags = ["-Clinker=/usr/bin/true", "-Csave-temps", "-Csymbol-mangling-version=v0",
                 "-Awarnings", f"--remap-path-prefix={ROOT}=/w", f"--remap-path-prefix={scratch}=/probe"]
        env = dict(os.environ, CARGO_HOME=str(scratch / "home"), CARGO_TARGET_DIR=str(scratch / "target"),
                   CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", pair.TRIPLE],
                       cwd=app, env=env, check=True, stderr=subprocess.PIPE)
        fp.check(not (scratch / "home/registry").exists(), "registry was used")
        deps = scratch / "target" / pair.TRIPLE / "release/deps"
        opts = [*flags, "--edition=2021", "--target=" + pair.TRIPLE, "--crate-name=pair_set",
                "-Copt-level=3", "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=4",
                "-Ldependency=" + str(deps)]
        for dep in ("jem_alloc", "serde_core", "serde_json"):
            lib, = deps.glob(f"lib{dep}-*.rlib")
            opts += ["--extern", f"{dep}={lib}"]
        if control:
            opts += ["--cfg", control]
        subprocess.run(["rustc", "+1.95.0", *opts, "main.rs"], cwd=scratch, check=True)
        objs = []
        for path in sorted(scratch.glob("pair_set.pair_set.*.rcgu.o")):
            data = path.read_bytes()
            if data.startswith(b"\x7fELF"):
                objs.append(data)
        funcs = [f for data in objs for f in v.named(fp.Obj(data)).functions() if "15deserialize_seq" in f[0]]
        result = fp.pick(funcs, WINDOW)
        if not control:
            frames = []
            for data in objs:
                obj = Object(data)
                for names, sec, start, size in obj.functions():
                    if result[0] in names:
                        frames.append(obj.frame(sec, start))
            frame, = frames
            status = cause(frame, load_target().frame(VA))
            fp.check(status in ("equal", "padding"), "unwind: " + status)
            print("Unwind comparison", status)
        return result


def symbols(record):
    """Compare Rust v0 paths without the two observed host-specific serde crate IDs."""
    def name(value):
        if not isinstance(value, str) or not value.startswith("_R"):
            return value
        suffix = ".llvm" if value.endswith(".llvm") else ""
        raw = value.removesuffix(".llvm")
        text = subprocess.check_output(["c++filt", "-s", "rust", raw], text=True).strip()
        fp.check(text and text != raw, "unparsed Rust symbol")
        return (text.replace("serde_json[76c9f95b80d3198a]", "serde_json[5a1a35073258a4e7]")
                    .replace("serde_core[674dbacc04c4e9c]", "serde_core[156176a489de99fb]") + suffix)

    def visit(x):
        if isinstance(x, dict):
            return {k: name(v) if k in ("compiled_symbol", "symbol") else visit(v)
                    for k, v in x.items()}
        if isinstance(x, list):
            return [visit(v) for v in x]
        return x

    return visit(record)


def same_record(built, saved):
    a, b = fp.stable(built), fp.stable(saved)
    if a == b:
        return True
    linux = fp.stable(json.loads((HERE / "linux.json").read_bytes()))
    return a == linux and symbols(a) == symbols(b)


def recompile(t, write):
    for i in range(2):
        function = build()
        recs, blob = fp.records(t, [WINDOW], lambda _: function)
        if write and i == 0:
            (HERE / "records.json").write_text(json.dumps(v.document(recs, blob), indent=1) + "\n")
            (HERE / "bodies.bin").write_bytes(blob)
        old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_213_2104)
        fp.check(same_record(v.document(recs, blob), old), "record changed")
        fp.check(blob == (HERE / "bodies.bin").read_bytes(), "compiled bytes changed")
        print("Offline build", i + 1, "matches the saved record")
    for control in ("neg_width", "neg_wrapper"):
        name, code, fields = build(control)
        if len(code) == 1133:
            diff = fp.compare(code, t.at(VA, 1133), fp.plain(fields))
            fp.check(not diff["relocation_qualified"], control + " matched")
            print("NEGATIVE", control, "non-relocation differences", diff["non_relocation_difference_offsets"])
        else:
            print("NEGATIVE", control, len(code), "bytes instead of 1133")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    target = fp.Target()
    if args.write or args.rebuild:
        recompile(target, args.write)
    v.self_test(target)
    from context import context
    print("Two direct calls use the _Unwind_Resume PLT exception to the FDE check")
    context(target, json.loads((HERE / "records.json").read_bytes())["records"][0], fp.check)
