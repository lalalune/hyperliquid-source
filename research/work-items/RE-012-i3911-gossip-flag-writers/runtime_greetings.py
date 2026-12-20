"""Local integration with the node-runtime greeting logger and three-byte prefix decoder."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def expected():
    lines = []
    for octet in range(256):
        date = "2024-02-29T23:59:59.001" if octet < 128 else "2024-03-01T00:00:00"
        for value in (False, True):
            for _ in (0, 1):
                record = ["got tcp greeting", {"Ip": f"192.0.2.{octet}"}, value]
                lines.append(json.dumps([date, record], separators=(",", ":"))+"\n")
    return "".join(lines).encode("ascii")


def run(out):
    deps = out / "runtime"
    manifest = ROOT / "src/node-runtime/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                    "--manifest-path", manifest, "--target-dir", deps,
                    "--message-format=short", "-j2"], cwd=ROOT, check=True)
    codec, = (deps / "debug/deps").glob("libbincode_fork-*.rlib")
    exe = out / "greetings"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "--error-format=short", HERE / "driver.rs",
                    "-Ldependency="+str(deps / "debug/deps"),
                    "--extern", "node_runtime="+str(deps / "debug/libnode_runtime.rlib"),
                    "--extern", "bincode_fork="+str(codec), "-o", exe], cwd=out, check=True)
    with tempfile.TemporaryDirectory(dir=out) as local:
        rows = subprocess.check_output([exe, local], cwd=out)
    if rows != expected():
        raise ValueError("decoder and greeting log")
    print("512 prefixes 508 rejected 1024 greetings", len(rows), sha256(rows).hexdigest())
    return rows
