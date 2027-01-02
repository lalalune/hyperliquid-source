"""Isolate Cargo's -C metadata effect using original paths and one dependency set."""
import json
from pathlib import Path
import re
import subprocess
import sys
import tomllib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from verify import ROOT, CRATE, extract, require, sha

out = Path(sys.argv[1]).resolve()
deps = out / "original/release/deps"


def arguments(run, crate):
    log = (out / (run + ".log")).read_text()
    line, = [line for line in log.splitlines()
             if "bin/rustc --crate-name " in line and f"--crate-name {crate} " in line and "--crate-type lib " in line]
    metadata, = re.findall(r" -C metadata=([a-f0-9]{16}) ", line)
    suffix, = re.findall(r" -C extra-filename=-([a-f0-9]{16}) ", line)
    return metadata, suffix


def fingerprint(run, crate, profile="release"):
    package = crate.replace("_", "-")
    folder = out / run / profile / ".fingerprint"
    record, = sorted(folder.glob(f"{package}-*/lib-{crate}.json"))
    values = json.loads(record.read_text())
    return {key: values[key] for key in ("path", "profile", "deps", "rustc", "rustflags")}


def compile_lib(crate, edition, source, metadata, externs, dest):
    # No command execution from logs. Only the validated metadata value varies.
    cmd = ["rustc", "+1.95.0", "--crate-type", "lib", "--crate-name", crate,
           "--edition", edition, "-C", "opt-level=3", "-C", "overflow-checks=on",
           "-C", "relocation-model=static", "-C", f"metadata={metadata}",
           "-L", f"dependency={deps}", "--emit=llvm-ir,metadata", "--out-dir", str(dest)]
    for name, path in externs.items():
        cmd.extend(["--extern", f"{name}={path}"])
    subprocess.run(cmd + [str(source)], check=True)
    return (dest / (crate + ".ll")).read_text()


def one_symbol(ir, prefix):
    name, = set(re.findall(prefix + r"[0-9a-f]{16}E", ir))
    return name


def probe(fees_meta, segments_meta):
    dest = out / "metadata" / (fees_meta + "-" + segments_meta)
    dest.mkdir(parents=True, exist_ok=True)
    fees = ROOT / "src/node115-fees"
    names = tomllib.loads((fees / "Cargo.toml").read_text())["dependencies"]
    externs = {}
    for name in names:
        crate = name.replace("-", "_")
        path, = sorted(deps.glob(f"lib{crate}-*.rmeta"))
        externs[crate] = path
    first = compile_lib("node115_fees", "2024", fees / "src/lib.rs", fees_meta, externs, dest)
    second = compile_lib("node115_fee_segments", "2021", CRATE / "src/lib.rs", segments_meta,
                         {"node115_fees": dest / "libnode115_fees.rmeta"}, dest)
    single = one_symbol(first, "_ZN12node115_fees11volume_fold18accumulate_compact17h")
    require(single in second, "single import")
    return [single, one_symbol(second, "_ZN20node115_fee_segments5batch17h")]


def main():
    fees, segments = "node115_fees", "node115_fee_segments"
    data = {}
    original = extract(out / "original")
    require(original == extract(out / "a") == extract(out / "b"), "extension changed compact object")
    for run in ("original", "a", "b", "alias"):
        body, rows = extract(out / run)
        require(body == original[0], "different compact body")
        data[run] = dict(body_sha256=sha(body), relocations=rows)
        for crate in (fees, segments):
            meta, suffix = arguments(run, crate)
            data[run][crate] = dict(metadata=meta, artifact=suffix, **fingerprint(run, crate))
    require(data["original"] == data["a"] == data["b"], "Cargo inputs changed")
    left, right = data["original"][fees], data["alias"][fees]
    for key in ("deps", "profile", "rustc", "rustflags"):
        require(left[key] == right[key], "dependency confounder " + key)
    require(left["path"] != right["path"], "same path")
    grid = {}
    for i in ("original", "alias"):
        for j in ("original", "alias"):
            pair = probe(data[i][fees]["metadata"], data[j][segments]["metadata"])
            grid[i + "/" + j] = pair
            require(pair[0] == data[i]["relocations"][0]["symbol"], "accumulator dependency")
            if i == j:
                require(pair[1] == data[i]["relocations"][2]["symbol"], "batch diagonal")
    require(len({v[0] for v in grid.values()}) == 2, "single did not change")
    require(len({v[1] for v in grid.values()}) == 4, "batch input not distinguished")
    print(json.dumps(dict(builds=data, metadata_grid=grid), indent=2))


if __name__ == "__main__":
    main()
