"""Build both previously published Rayon models as 2021 crates, without running them."""
import os
from pathlib import Path
import subprocess
import tempfile


def rebuild(root, previous, extract):
    version = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip()
    if version != "rustc 1.95.0 (59807616e 2026-04-14)":
        raise ValueError(version)
    print(version, flush=True)
    group = previous.parent / "RE-009-node115-abci-group-identity/batch.rs"
    specs = [("live_probe", previous / "live/src/main.rs", 256, "10live_probe7advance17h", []),
             ("batch_probe", group, 11, "11batch_probe7inspect4call17h", ["--cfg", "inspect"])]
    work = root / "work"
    work.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        # Only the locked dependency builds are reused across rustc invocations.
        subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                        "-j6", "--target-dir", tmp, "--manifest-path", previous / "live/Cargo.toml"],
                       check=True, cwd=root, env=dict(os.environ, RUSTFLAGS=""))
        deps = Path(tmp) / "release/deps"
        args = ["rustc", "+1.95.0", "--edition=2021", "-Copt-level=3", "-Clto=thin",
                "-Coverflow-checks=yes", "-Cllvm-args=-import-instr-limit=250",
                "-Csave-temps", "-L", f"dependency={deps}"]
        for lib in ("rayon", "tikv_jemallocator"):
            path, = sorted(deps.glob(f"lib{lib}-*.rlib"))
            args.extend(["--extern", f"{lib}={path}"])
        builds = []
        for n in range(2):
            out = Path(tmp) / str(n)
            out.mkdir()
            units = {}
            for name, src, count, needle, flags in specs:
                subprocess.run([*args, "--crate-name", name, f"-Ccodegen-units={count}",
                                *flags, "--out-dir", out, src.relative_to(root)], cwd=root, check=True)
                symbol, body, fields = next_unique(
                    item for path in sorted(out.glob(f"{name}.{name}.*.rcgu.o"))
                    for item in extract(path.read_bytes(), [needle]))
                print(n + 1, name, len(body), len(fields), "RELA", flush=True)
                units[name] = (symbol, body, fields)
            builds.append(units)
        if builds[0] != builds[1]:
            raise ValueError("two builds disagree")
        return builds[0]


def next_unique(items):
    result, = items
    return result
