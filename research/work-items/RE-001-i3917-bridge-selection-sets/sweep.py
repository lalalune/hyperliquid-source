"""Build the quads, nrefs, oids and addrs2 probes at codegen units 2 to 7 and report whether each collect equals #115.

Negative results are part of the evidence: each crate's unit count in verify.py is the only setting where its collects match; 0x5346420 matches at none.
Usage: python3 sweep.py   (needs rustc 1.95.0 and the #115 binary; takes a few minutes)
"""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from objects import HERE, ROOT, Image, functions_in  # noqa: E402
from byte_progress import compare  # noqa: E402

PLT = 4
TARGETS = (("quads", "4sets5num_a", 0x5346A40), ("nrefs", "4sets6nref_a", 0x5345CA0),
           ("oids", "4sets5oid_a", 0x5346BE0), ("oids", "4sets5big_a", 0x5346040), ("oids", "4sets9row_ids_a", 0x5345A40),
           ("addrs2", "4sets5adr_a", 0x5346790), ("addrs2", "4sets11row_addrs_a", 0x5346420))


def collect(crate, mark, units):
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as out:
        env = dict(os.environ, RUSTC_BOOTSTRAP="1", RUSTC_WRAPPER=str(HERE / "share-generics.sh"),
                   RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--release", "--offline", "--locked",
                        "--manifest-path", HERE / "probe/Cargo.toml", "-p", crate, "--bin", crate,
                        "--target-dir", out, "--", "-Csave-temps", "-Ccodegen-units=%d" % units],
                       check=True, cwd=ROOT, stderr=subprocess.DEVNULL, env=env)
        every = dict()
        for path in sorted(Path(out, "release/deps").glob(crate + "-*." + crate + ".*.rcgu.o")):
            for name, body, rows in functions_in(path.read_bytes(), dict()):
                every.setdefault(name, (body, rows))
    probe = [n for n in every if n.endswith(mark)]
    callee = set(r["symbol"] for r in every[probe[0]][1] if "8BTreeSet" in r["symbol"] and r["kind"] == PLT)
    name = callee.pop()
    return every.get(name, every.get(name.removeprefix(".text."), (None, None)))


def main():
    image = Image()
    for crate, mark, start in TARGETS:
        for units in range(2, 8):
            body, rows = collect(crate, mark, units)
            if body is None:
                print("%s codegen-units=%d: the collect body was not found" % (crate, units))
                continue
            code = image.read(start, len(body))
            same = False
            if image.ends.get(start) == start + len(body):
                masks = [dict(offset=r["offset"], kind=r["kind"], addend=r["addend"], width=4) for r in rows]
                same = compare(body, code, masks)["relocation_qualified"]
            verdict = "equal outside operands" if same else "differs"
            print("%s codegen-units=%d: %d bytes against %d at %#x, %s"
                  % (crate, units, len(body), image.ends[start] - start, start, verdict))


if __name__ == "__main__":
    main()
