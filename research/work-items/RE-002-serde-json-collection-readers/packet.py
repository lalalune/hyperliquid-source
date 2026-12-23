"""serde_json readers of an address set and of the log filter topics of node #115 (0x1e3b3b0, 0x1e37200).

Options as in RE-002-node115-part-vendored-crates-14-idna/packet.py: none to replay the stored bodies, --rebuild DIR to
compile the harness again and compare, --write to store.
"""
import importlib.util
import os
from pathlib import Path
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location(
    "packet_idna", HERE.parent / "RE-002-node115-part-vendored-crates-14-idna/packet.py")
K = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(K)


def compile_one(packet, build, directory):
    """Build the harness; only the probe crate takes the unit count, its dependencies keep the release default."""
    target = directory / (build["name"] + "-target")
    environment = dict(os.environ, CARGO_TARGET_DIR=str(target), RUSTFLAGS="-C save-temps", CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j5", "--bin", "json_probe",
                    "--", "-Ccodegen-units=%d" % build["units"]],
                   cwd=packet / "harness", env=environment, check=True, stderr=subprocess.DEVNULL)
    functions, shared = {}, {}
    for path in sorted((target / "release/deps").glob("json_probe-*.o")):
        if path.read_bytes()[:4] == b"\x7fELF":
            found, data = K.S.read_object(path)
            shared.update(data)
            for name, body, fields in found:
                functions.setdefault((name, body), (name, body, fields))
    shutil.rmtree(target)
    sizes = K.collections.defaultdict(set)
    for name, body, _ in functions.values():
        sizes[name].add(len(body))
    resolve = lambda f, w: shared.get(w[1], w) if w[0] == "symbol" and f["kind"] == K.S.PC32 else w
    return [(n, b, [(f, resolve(f, w)) for f, w in fields], sizes) for n, b, fields in functions.values()]


def controls(image, records, data):
    """Four damaged inputs that check() must refuse. These bodies read no comparable constant, so the fourth is a wrong place."""
    first, second = records[:2]
    at, size = first["source_offset"], first["end"] - first["start"]
    masked = {f["offset"] + i for f in first["relocations"] for i in range(4)}
    flipped = bytearray(data)
    flipped[at + next(i for i in range(size) if i not in masked)] ^= 1
    rehashed = dict(first, source_body_sha256=K.digest(bytes(flipped[at:at + size])))
    moved = dict(first, start=second["start"], end=second["end"])
    trials = [(first, bytes(flipped)), (rehashed, bytes(flipped)), (dict(first, end=first["end"] - 1), data), (moved, data)]
    rejected = 0
    for record, bodies in trials:
        try:
            K.check(image, record, bodies)
        except Exception:
            rejected += 1
    K.require(rejected == len(trials), "a negative control passed")
    return rejected


K.compile_one, K.controls = compile_one, controls
if __name__ == "__main__":
    K.main(HERE)
