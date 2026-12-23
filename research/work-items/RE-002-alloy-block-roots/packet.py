"""alloy-trie HashBuilder::update and the two block root functions of node #115 (0x430d990, 0x43144e0, 0x43140f0).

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
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--locked", "--offline", "-j5", "--bin", "hl_tr_probe",
                    "--", "-Ccodegen-units=%d" % build["units"]],
                   cwd=packet / "harness", env=environment, check=True, stderr=subprocess.DEVNULL)
    functions, shared = {}, {}
    for path in sorted((target / "release/deps").glob("hl_tr_probe-*.o")):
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


K.compile_one = compile_one
if __name__ == "__main__":
    K.main(HERE)
