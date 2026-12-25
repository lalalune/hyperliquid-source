"""Rebuild the three Rust functions used by compare.py from the MIT source packet."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

from compare import DIGEST, LOCK, PRIOR, SEARCH, STEP, require, sha


def main():
    print("RE-008-i3928-pair23-B-vote-locks", DIGEST)
    spec = importlib.util.spec_from_file_location("vote_locks", PRIOR / "census.py")
    packet = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(packet)
    source = packet.source()
    doc = json.loads((PRIOR / "census.json").read_bytes())
    require(sha(source.encode()) == doc["source_sha256"] and doc["target_sha256"] == DIGEST,
            "source or target")
    expected = (PRIOR / "bodies.bin").read_bytes()
    # The Darwin LLVM build does not support the packet's Linux -threads=2 option.
    packet.FLAGS = [opt for opt in packet.FLAGS if opt != "-Cllvm-args=-threads=2"]
    packet.FLAGS.insert(2, "--target=x86_64-unknown-linux-gnu")
    print(subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip())
    print(" ".join(packet.FLAGS))
    print("probe.rs", sha(source.encode()))
    with tempfile.TemporaryDirectory(dir=os.getenv("TMPDIR", "work")) as temp:
        root = Path.cwd()
        os.chdir(temp)
        try:
            Path("work").mkdir()
            for n in (1, 2):
                funcs = packet.build(source)
                vote, = funcs["vote"]
                lock, = funcs[packet.fields(vote)[5][2]]
                edges = packet.fields(lock)
                require(lock[3].data() == expected, "lock bytes")
                require([list(e) for e in edges] == doc["records"][0]["calls"], "lock symbols")
                print(n, hex(LOCK), "size", len(expected), "Rust SHA-256", sha(expected))
                for va, symbol in [(SEARCH, edges[1][2]), (STEP, edges[2][2])]:
                    fn, = funcs[symbol]
                    helper = doc["placed"][hex(va)]
                    raw = fn[3].data()
                    require(raw.hex() == helper["raw"], "helper bytes")
                    # Local anonymous Location symbols may have different suffixes.
                    fields = packet.fields(fn)
                    require([(p, k) for p, k, _ in fields] ==
                            [(p, k) for p, k, _, _ in helper["bindings"]], "helper relocations")
                    print(n, hex(va), "size", len(raw), "Rust SHA-256", sha(raw))
        finally:
            os.chdir(root)


if __name__ == "__main__":
    main()
