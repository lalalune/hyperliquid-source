# SPDX-License-Identifier: MIT
"""Stage the clearinghouse probe. This compiler step needs no captured image."""

import argparse
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
HARNESS = HERE.parent / "RE-010-node115-exchange-state-clones/harness"
VERSION = "rustc 1.95.0 (59807616e 2026-04-14)"


def check(value, why):
    if not value:
        raise ValueError(why)


def sha(value):
    return hashlib.sha256(value).hexdigest()


def edit(text, before, after):
    check(text.count(before) == 1, before)
    return text.replace(before, after)


def reorder(source, ty, names):
    start = source.index("pub struct " + ty)
    begin, end = source.index("{\n", start) + 2, source.index("\n}", start)
    lines = source[begin:end].splitlines()
    by_field = {line.strip().split(":")[0].removeprefix("pub "): line for line in lines}
    check(len(lines) == len(names) and set(by_field) == set(names), ty)
    return source[:begin] + "\n".join(by_field[k] for k in names) + source[end:]


def stage(root, folder, control=None):
    check(control in (None, "table", "median", "iterators"), "unknown control")
    shutil.copytree(root / "src", folder)
    path = folder / "oracle_hip3.rs"
    text = path.read_text(encoding="utf-8")
    text = reorder(text, "Oracle ", "pxs2 err_dur_guard ror msoe lmpe psro pmpo pmep mpcg".split())
    text = reorder(text, "Clearinghouse ", (
        "meta user_states oracle total_net_deposit total_non_bridge_deposit perform_auto_deleveraging "
        "adl_shortfall_remaining bridge2_withdraw_fee daily_exchange_scaled_and_raw_vlms halted_assets "
        "override_max_signed_distances_from_oracle max_withdraw_leverage last_set_global_time lnsgt "
        "usdc_ntl_scale isolated_external isolated_oracle moh znfn"
    ).split())
    if control != "median":
        text = reorder(text, "MedianStreamTracker<", ["v", "m", "b"])
    text = edit(text, "pub struct OracleKindMap<T>(pub [T; 3]);",
                "pub struct OracleKindMap<T>(pub T, pub T, pub T);")
    path.write_bytes(text.encode())

    path = folder / "trackers.rs"
    text = path.read_text(encoding="utf-8")
    if control != "table":
        text = edit(text, "L1Map<votes::MarginTableId, MarginTableSerde>",
                    "L1Map<votes::MarginTableId, StoredTable>")
    path.write_bytes(text.encode() + b"\n" + (HERE / "tiers.rs").read_bytes())

    # Retain the original harness's maps consumer in every build.
    path = folder / "main.rs"
    prefix, tail = path.read_bytes().split(b'#[cfg(not(feature = "maps"))]')
    _, body = tail.split(b'#[cfg(feature = "maps")]\nfn main() {')
    support = (HERE / "consumers.rs").read_bytes()
    if control == "iterators":
        support = b"\n".join(line for line in support.splitlines() if not line.startswith(b"    retain::<"))
    path.write_bytes(prefix + support + b"\nfn main() {\n    keep_clearinghouse();\n" + body)


def dependencies(directory, env):
    build = directory / "target"
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline",
                    "--manifest-path", HARNESS / "Cargo.toml", "--target-dir", build,
                    "--", "--diagnostic-width=160"], env=env, cwd=directory, check=True)
    return build / "release/deps"


def command(deps):
    args = ["rustc", "+1.95.0", "--edition=2021", "--crate-name=exchange_clone",
            "--diagnostic-width=160", "-Copt-level=3", "-Coverflow-checks=yes",
            "-Ccodegen-units=10", "-Csymbol-mangling-version=v0", "-Cembed-bitcode=yes",
            "-Clto=thin", "-L", f"dependency={deps}"]
    for name in ("bytes", "indexmap", "hashbrown", "rustc_hash", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{name}-*.rlib")
        args += ["--extern", f"{name}={lib}"]
    return args


def compile_probe(tmp, deps, env, control=None):
    directory = tmp / (control or "primary")
    directory.mkdir()
    stage(HARNESS, directory / "src", control)
    subprocess.run(command(deps) + ["-Csave-temps", "--out-dir", ".", "src/main.rs"],
                   cwd=directory, env=env, check=True)
    objects = sorted(directory.glob("exchange_clone.exchange_clone.*.rcgu.o"))
    check(objects and len(objects) <= 10, "post-LTO objects")
    return objects


def direct(records):
    ids = {r["symbol"]: idx for idx, r in enumerate(records)}
    return [ids[f["symbol"]] for f in records[0]["fields"] if f["type"] == 4 and f["symbol"] != "_Unwind_Resume"]


def controls(raw, rows, other, trial, name):
    check(raw[:rows[0]["length"]] == other[:trial[0]["length"]], "parent body changed")
    original, mutated = direct(rows), direct(trial)
    check(len(original) == len(mutated) == 84, "direct local calls")
    changed = []
    for i, (a, b) in enumerate(zip(original, mutated, strict=True)):
        x, y = rows[a], trial[b]
        if x["sha256"] != y["sha256"]:
            changed.append(i)
    if name == "median":
        check(changed == [9], "only the median tree should change")
        x, y = rows[original[9]], trial[mutated[9]]
        check(x["frame"] == y["frame"] and x["length"] == y["length"] == 1708, "frame control")
        diff = [j for j in range(1708) if raw[x["offset"] + j] != other[y["offset"] + j]]
        check(len(diff) == 35 and set(diff).isdisjoint(
            f["offset"] + i for f in x["fields"] for i in range(4)
        ), "same-length control")
    if name == "table":
        check([trial[mutated[i]]["length"] for i in (1, 54, 82)] == [2090, 108, 284], "table control")
    if name == "iterators":
        check([trial[mutated[i]]["length"] for i in (71, 79)] == [39, 845], "cleanup control")
    return {"parent": trial[0]["sha256"], "changed": changed,
            "different": [[i, trial[mutated[i]]["length"], trial[mutated[i]]["sha256"]] for i in changed]}


def native(directory, deps, env):
    """Run only the local Rust values. No captured code is linked."""
    stage(HARNESS, directory / "src")
    path = directory / "src/main.rs"
    prefix, _ = path.read_bytes().split(b"fn main() {")
    path.write_bytes(prefix + (HERE / "native.rs").read_bytes())
    subprocess.run(command(deps) + ["-o", "typed", "src/main.rs"], cwd=directory, check=True, env=env)
    logical = subprocess.check_output(["./typed"], cwd=directory, env=env)
    check(sha(logical) == "63f0bff0c443d81dbc7cae61d64438c7ec42b2cb3abde442ef5bb0772c3bbd32",
          "native projection")
    print("logical data", len(logical), sha(logical))
    return logical


def produce(output):
    from sections import Units, encode

    env = dict(os.environ, CARGO_NET_OFFLINE="true", CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0",
               RUSTUP_NO_UPDATE_CHECK="1")
    check(subprocess.check_output(["rustc", "+1.95.0", "-V"], env=env, text=True).strip() == VERSION,
          "toolchain version")
    pins = (HERE / "inputs.sha256").read_text(encoding="ascii").splitlines()
    check(len(pins) == len(set(pins)) == 16, "input count")
    for line in pins:
        expected, path = line.split("  ")
        check(sha((ROOT / path).read_bytes()) == expected, path)

    output.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        deps = dependencies(tmp, env)
        # Save only the extracted sections between builds. LLVM also leaves a
        # private copy of each standard-library intermediate for every run.
        with tempfile.TemporaryDirectory(dir=tmp) as scratch:
            raw, rows = Units(compile_probe(Path(scratch), deps, env)).extract()
        print("primary", len(rows), len(raw), sha(raw))
        results = {}
        for control in ("table", "median", "iterators"):
            with tempfile.TemporaryDirectory(dir=tmp) as scratch:
                other, trial = Units(compile_probe(Path(scratch), deps, env, control)).extract()
            results[control] = controls(raw, rows, other, trial, control)
            print(control, "same parent, changed child calls", results[control]["changed"])
        with tempfile.TemporaryDirectory(dir=tmp) as scratch:
            logical = native(Path(scratch), deps, env)
    for path, data in (("logical.bin", logical), ("objects.bin", raw), ("objects.json", encode(rows)), ("controls.json", encode(results))):
        (output / path).write_bytes(data)
        print(path, len(data), sha(data))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    produce(parser.parse_args().output.resolve())
