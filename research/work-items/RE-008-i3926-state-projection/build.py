"""Build the unlinked Linux symbol and the separate synthetic Rust model."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
TARGET = "x86_64-unknown-linux-gnu"


def extract(obj, sec):
    fields = []
    for pos, (kind, idx, addend) in sorted(obj.relocations(sec).items()):
        symbol = obj.symbol(idx).split("17h")[0]
        row = dict(offset=pos, kind=kind, addend=addend, symbol=symbol)
        if kind == 2:
            _, _, table, off, _ = obj.syms[idx]
            row["double"] = obj.section(table)[off:off+8].hex()
        fields.append(row)
    frame = json.loads(json.dumps(obj.frame(sec, 0), default=bytes.hex))
    return obj.section(sec), dict(fields=fields, frame=frame)


def dependency(work, cross):
    manifest = HERE.parent / "RE-008-i3926-timed-ema/Cargo.toml"
    home, out = work / "home", work / "cargo"
    home.mkdir()
    env = dict(os.environ, CARGO_HOME=str(home), CARGO_TARGET_DIR=str(out), CARGO_BUILD_JOBS="2")
    command = ["cargo", "+1.95.0", "build", "--offline", "--locked", "--release",
               "-p", "base", "--manifest-path", manifest]
    if cross:
        env["RUSTFLAGS"] = "-Clinker=true -Awarnings -Cembed-bitcode=yes"
        command.extend(["--target", TARGET])
        out = out / TARGET
    else:
        env["RUSTFLAGS"] = "-Awarnings"
        env["CARGO_PROFILE_RELEASE_LTO"] = "off"
    subprocess.run(command, cwd=work, check=True, env=env)
    deps = out / "release/deps"
    chrono, = deps.glob("libchrono-*.rlib")
    return ["-L", "dependency=" + str(deps), "--extern", "chrono=" + str(chrono)]


def objects(uc):
    with tempfile.TemporaryDirectory() as name:
        folder = Path(name)
        flags = dependency(folder, True)
        text = (HERE / "probe.rs").read_text()
        if text.count("1e9") != 1:
            raise ValueError("divisor control")
        for tag, source in (("main", text), ("control", text.replace("1e9", "1e6"))):
            work = folder / tag
            work.mkdir()
            shutil.copyfile(HERE.parent / "RE-010-i3924-ad23-liquidate-handlers/allocator.rs",
                            work / "allocator.rs")
            (work / "probe.rs").write_text(source)
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", "--target=" + TARGET,
                            "-O", "-Coverflow-checks=yes", "-Cembed-bitcode=yes", "-Clto=thin",
                            "-Csave-temps", "-Ccodegen-units=4", "--emit=obj", "--crate-type=bin",
                            *flags, "probe.rs"], cwd=work, check=True)
            found = []
            for path in work.glob("*.o"):
                obj = uc.Object(path.read_bytes())
                for names, sec, pos, length in obj.functions():
                    if not any("SpecFromIterNested" in s and "9from_iter" in s for s in names):
                        continue
                    if not any("9tree_next" in obj.symbol(j) for _, j, _ in obj.relocations(sec).values()):
                        continue
                    if pos or length != len(obj.section(sec)):
                        raise ValueError("partial object")
                    found.append(extract(obj, sec))
            result, = found
            yield result


def model():
    with tempfile.TemporaryDirectory() as name:
        work = Path(name)
        flags = dependency(work, False)
        for mode in (["--test"], ["--cfg", "model"]):
            binary = work / "synthetic"
            subprocess.run(["rustc", "+1.95.0", "--edition=2021", *mode, *flags,
                            HERE / "probe.rs", "-o", binary], cwd=work, check=True)
            if mode == ["--test"]:
                subprocess.run([binary, "--test-threads=1"], check=True)
            else:
                return subprocess.check_output([binary], text=True).splitlines()
