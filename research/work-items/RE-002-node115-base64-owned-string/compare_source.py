"""Compile the public, checksum-pinned reference and compare it on the host."""
import hashlib
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile

from comparison import project, samples

packet = Path(__file__).resolve().parent
archive = Path(sys.argv[1])
assert hashlib.sha256(archive.read_bytes()).hexdigest() == "0ea22880d78093b0cbe17c89f64a7d457941e65759157ec6cb31a31d652b05e5"
alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
with tempfile.TemporaryDirectory() as tmp:
    with tarfile.open(archive) as handle:
        handle.extractall(tmp, filter="data")
    compiler = ["rustc", "+1.95.0", "--edition=2021"]
    subprocess.run([*compiler, "--cfg", 'feature="std"', "--cap-lints=allow", "--crate-type=rlib",
                    "--crate-name", "base64", "base64-0.20.0/src/lib.rs", "-o", "libref.rlib"], cwd=tmp, check=True)
    subprocess.run([*compiler, "--extern", "base64=libref.rlib", str(packet/"reference.rs"), "-o", "reference"], cwd=tmp, check=True)
    cases = samples()
    out = subprocess.check_output([str(Path(tmp)/"reference")], cwd=tmp, input="".join(x.hex()+"\n" for x in cases).encode())
rows = out.splitlines()
assert len(rows) == len(cases)
for raw, row in zip(cases, rows):
    standard, unpadded, url = row.split(b"\t")
    assert (standard, unpadded, url) == (project(raw, alphabet, True), project(raw, alphabet, False),
                                        project(raw, alphabet[:-2]+b"-_", True))
print(f"base64 0.20.0 reference matched all three configurations for {len(cases)} ordinary inputs")
