"""Node #115 JSON UserState reader at 0x40bcb50. Run from the repository root."""
import argparse
import importlib.util
import json
import os
import runpy
from pathlib import Path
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
from unwind_compare_115 import Object, cause, load_target
from prepare import stage

VA = 0x40BCB50
WINDOW = dict(va=VA, symbol=r"7StrRead\w+18deserialize_struct\w+13PerpUserState\w+9___Visitor",
              callees={
                  r"10peek_error": 0x3ef1a90, r"12has_next_key": 0x3f479f0,
                  r"9parse_str": 0x5c56b60, r"12ignore_value": 0x3ef1b00,
                  r"15deserialize_str\w+8DateTime": 0x3fd2100,
                  r"18deserialize_struct\w+15ScaledAndRawVlm": 0x40c0970,
                  r"18deserialize_number": 0x3ef2dc0, r"4Ntli\w+11Deserialize": 0x46a7a50,
                  r"18deserialize_struct\w+11PositionMap": 0x401ad80,
                  r"26deserialize_newtype_struct\w+15DailyScaledVlms": 0x3c86010,
                  r"16has_next_element": 0x3f4cb30, r"7end_seq": 0x3ef3560, r"7end_map": 0x3ef34a0,
                  r"13drop_in_place\w+2io5error5ErrorE": 0x3f38b20, r"^_rjem_sdallocx$": 0x635de30,
                  r"4Perp\w+8PositionE10dying_next": 0x390eca0,
                  r"4Date\w+17AddCrossScaledVlmE10dying_next": 0x390e190,
                  r"13drop_in_placeNt\w+13PerpUserStateE": 0x3f3eab0,
                  r"8BTreeMap\w+17AddCrossScaledVlm\w+4Drop4drop": 0x3934bf0,
                  r"17peek_invalid_type": 0x3ef2ab0, r"5Error12fix_position": 0x4671240,
                  r"5Error6custom": 0x46f32c0,
                  r"24panic_const_add_overflow$": 0x1681da0, r"24panic_const_sub_overflow$": 0x1681e40,
                  r"13drop_in_place\w+22DailyScaledVlmsWrapper": 0x3f3e630,
                  r"13drop_in_place\w+11PositionMap": 0x3f401a0,
                  r"13drop_in_placeI\w+6Result\w+13PerpUserState": 0x3f1ff80,
                  r"16panic_in_cleanup": 0x1680cab, r"^_Unwind_Resume$": fp.UNWIND_RESUME})
v.HERE, v.WINDOWS = HERE, [WINDOW]
v.BITS = [(0, 0), (0x13, 4), (0x1dd, 2), (0x400, 3), (0xc88, 1), (0x125f, 2), (0x17ac, 6), (0x1d3e, 5)]


def _strict_object_pairs_222_0134(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate JSON key in records.json: {key}")
        obj[key] = value
    return obj


def compile_reader(root, opts, control=""):
    directory = root / (control or "reader")
    directory.mkdir()
    flags = ["--cfg", control] if control else []
    subprocess.run(["rustc", "+1.95.0", "--crate-name=pair_set", *opts, "--out-dir", str(directory),
                    *flags, "--emit=obj", "main.rs"], cwd=root, check=True)
    objects = [p.read_bytes() for p in sorted(directory.glob("pair_set.pair_set.*.rcgu.o"))]
    functions = [f for data in objects for f in v.named(fp.Obj(data)).functions() if "18deserialize_struct" in f[0]]
    result = fp.pick(functions, WINDOW)
    if not control:
        frames = []
        constants = {}
        for data in objects:
            obj = Object(data)
            for names, sec, start, _ in obj.functions():
                if result[0] in names:
                    frames.append(obj.frame(sec, start))
            for ix, (_, _, sec, offset, size) in enumerate(obj.syms):
                if sec and size and sec < len(obj.sh):
                    constants[obj.symbol(ix)] = obj.section(sec)[offset:offset+size]
        frame, = frames
        status = cause(frame, load_target().frame(VA))
        fp.check(status in ("equal", "padding"), "unwind: " + status)
        print("Unwind comparison", status)
        for r in result[2]:
            if r["offset"] in (0x17b9, 0x182d, 0x18a1, 0x1915, 0x1989, 0x19fd):
                data = constants[r["symbol"]]
                fp.check(data == b"\x11duplicate field \x60\xc0\x01\x60\x00", "duplicate template")
                r["data"] = dict(bytes=data.hex(), relocations=[])
    return result


def build(root):
    app = stage(root)
    flags = ["-Clinker=/usr/bin/true", "-Csave-temps", "-Csymbol-mangling-version=v0",
             "-Awarnings", f"--remap-path-prefix={ROOT}=/w", f"--remap-path-prefix={root}=/probe"]
    env = dict(os.environ, CARGO_HOME=str(root / "home"), CARGO_TARGET_DIR=str(root / "target"),
               CARGO_ENCODED_RUSTFLAGS="\x1f".join(flags))
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked", "--target", pair.TRIPLE],
                   cwd=app, env=env, check=True, stderr=subprocess.PIPE)
    fp.check(not (root / "home/registry").exists(), "registry was used")
    deps = root / "target" / pair.TRIPLE / "release/deps"
    opts = [*flags, "--edition=2021", "--target=" + pair.TRIPLE, "-Copt-level=3",
            "-Coverflow-checks=yes", "-Clto=thin", "-Ccodegen-units=4",
            "-Ldependency=" + str(deps), "-Ldependency=" + str(root / "target/release/deps")]
    for dep in ("serde", "jem_alloc", "serde_core", "serde_json"):
        lib, = deps.glob(f"lib{dep}-*.rlib")
        opts += ["--extern", f"{dep}={lib}"]
    return opts


def same_record(built, saved):
    a, b = fp.stable(built), fp.stable(saved)
    if a == b:
        return True
    linux = fp.stable(json.loads((HERE / "linux.json").read_bytes()))
    if a != linux:
        return False
    # Only these two constants have a different anonymous name in the Linux object.
    aliases = {
        "anon.2b50ba57fc78a0754cecea257541c52f.111.llvm": "anon.28faef603b6388f855acd3125f9917d6.111.llvm",
        "anon.49a95a4779d33bf2ee1806a14ec3f774.71.llvm": "anon.ab226d4d1cad842ec3db96372ae43d5e.71.llvm",
    }
    decode = runpy.run_path(str(HERE.parent / "RE-002-node115-json-address-set/verify.py"))["symbols"]
    record = decode(a)
    for field in record["records"][0]["relocations"]:
        if field["symbol"] in aliases:
            field["symbol"] = aliases[field["symbol"]]
    return record == decode(b)


def recompile(t, write):
    for i in range(2):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            opts = build(root)
            function = compile_reader(root, opts)
            recs, blob = fp.records(t, [WINDOW], lambda _: function)
            if write and i == 0:
                (HERE / "records.json").write_text(json.dumps(v.document(recs, blob), indent=1) + "\n")
                (HERE / "bodies.bin").write_bytes(blob)
            old = json.loads((HERE / "records.json").read_text(), object_pairs_hook=_strict_object_pairs_222_0134)
            fp.check(same_record(v.document(recs, blob), old), "record changed")
            fp.check(blob == (HERE / "bodies.bin").read_bytes(), "compiled bytes changed")
            print("Offline build", i + 1, "matches the saved record")
            if i == 1:
                for control in ("neg_time", "neg_daily", "neg_positions"):
                    _, code, fields = compile_reader(root, opts, control)
                    if len(code) == 7492:
                        diff = fp.compare(code, t.at(VA, 7492), fp.plain(fields))
                        fp.check(not diff["relocation_qualified"], control + " matched")
                        print("NEGATIVE", control, "non-relocation differences", diff["non_relocation_difference_offsets"])
                    else:
                        print("NEGATIVE", control, len(code), "bytes instead of 7492")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--rebuild", action="store_true")
    args = parser.parse_args()
    target = fp.Target()
    if args.write or args.rebuild:
        recompile(target, args.write)
    v.self_test(target)
    print("Direct-call check allows _Unwind_Resume through the PLT")
    from context import context
    context(target, json.loads((HERE / "records.json").read_bytes())["records"][0], fp.check)
