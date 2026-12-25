"""Compile the public error constructor and two controls without target inputs."""
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RUST = ["rustc", "+1.95.0", "--crate-name", "errors", "--edition=2021", "-O",
        "-Coverflow-checks=yes", "-Ccodegen-units=16", "-Clto=thin",
        "-Csave-temps", "-Clinker=true"]


def dependencies(work):
    work.mkdir(parents=True, exist_ok=True)
    cmd = ["cargo", "+1.95.0", "test", "--locked", "--offline", "--release", "-j1",
           "--target-dir", work, "--bin", "error", "--message-format=json"]
    print("Building locked dependencies and running two independent Rust tests", flush=True)
    done = subprocess.run(cmd, cwd=HERE, stdout=subprocess.PIPE, text=True, check=True)
    libs = {}
    for line in done.stdout.splitlines():
        if not line.startswith("{"):
            print(line)
            continue
        record = json.loads(line)
        if record["reason"] == "compiler-artifact":
            name = record["target"]["name"]
            if name in ("tikv_jemallocator", "jsonrpsee_types"):
                libs[name], = [file for file in record["filenames"] if file.endswith(".rlib")]
    args = [*RUST, "-L", f"dependency={work}/release/deps"]
    for key in ("jsonrpsee_types", "tikv_jemallocator"):
        args += ["--extern", f"{key}={libs[key]}"]
    return args


def compile_probe(work, args):
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        folder = Path(tmp)
        (folder / "error.rs").write_bytes((HERE / "error.rs").read_bytes())
        subprocess.run([*args, "error.rs"], cwd=folder, check=True)
        return [p.read_bytes() for p in sorted(folder.glob("errors.errors.*.rcgu.o"))]
