"""Run the existing child-peer driver in a private local home and compare its full stdout."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CORPUS = HERE.parent / "RE-012-node115-gossip-child-status"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def history():
    raw = (CORPUS / "cases.tsv").read_bytes()
    if digest(raw) != "3c1cf009770f25f7e1afffbceabed492af678836b0942735f91f2a4a0cec5443":
        raise ValueError("recorded schedule changed")
    source, answers, lines = bytearray(), bytearray(), bytearray()
    total = emitted = 0
    rows = raw.decode("ascii").splitlines()[1:]
    for row in rows:
        fields, _, _, changed, response, output = row.split("\t")
        body = bytes.fromhex(response)
        line = bytes.fromhex(output)
        if changed not in ("0", "1") or (changed == "1") != bool(line):
            raise ValueError("change bit")
        source.extend((fields+"\n").encode("ascii"))
        answers.extend(struct.pack("<BI", int(changed), len(body)))
        answers.extend(body)
        lines.extend(line)
        emitted += int(changed)
        total += len(body)
    frozen = json.loads((CORPUS / "records.json").read_text())
    if (len(rows), emitted, total, len(lines)) != (324, 289, 126950, 815216):
        raise ValueError("schedule totals")
    if (digest(source), digest(answers+lines)) != (frozen["input_sha256"], frozen["output_sha256"]):
        raise ValueError("schedule hashes")
    return bytes(source), bytes(answers), bytes(lines)


def run(out, expected):
    manifest = ROOT / "src/node-runtime/Cargo.toml"
    deps = out / "runtime"
    result = subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--lib",
                             "--manifest-path", manifest, "--target-dir", deps,
                             "--message-format=json", "-j2"], cwd=ROOT,
                            stdout=subprocess.PIPE, check=True)
    libs = {}
    for line in result.stdout.splitlines():
        msg = json.loads(line)
        if msg["reason"] != "compiler-artifact":
            continue
        name = msg["target"]["name"]
        if name in ("chrono", "node_runtime"):
            path, = [p for p in msg["filenames"] if p.endswith(".rlib")]
            if name in libs:
                raise ValueError("ambiguous runtime library")
            libs[name] = path
    exe = out / "driver"
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", CORPUS / "driver.rs",
                    "-Ldependency="+str(deps / "debug/deps"),
                    "--extern", "chrono="+libs["chrono"], "--extern", "node_runtime="+libs["node_runtime"],
                    "-o", exe], cwd=out, check=True)
    inputs, replies, saved = history()
    with tempfile.TemporaryDirectory(dir=out) as local:
        actual = subprocess.check_output([exe, local], cwd=out, input=inputs)
    if saved != expected or actual != replies+saved:
        raise ValueError("runtime, recorded stream and reconstructed log disagree")
    print("runtime 324 decisions 126950 reply bytes 815216 log bytes", digest(actual))


if __name__ == "__main__":
    (ROOT / "work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as folder:
        run(Path(folder), history()[2])
