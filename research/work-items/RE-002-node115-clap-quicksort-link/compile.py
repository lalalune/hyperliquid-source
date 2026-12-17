"""Rebuild the locked clap 2.34.0 codegen unit, retaining its ThinLTO objects."""
from hashlib import sha256
from pathlib import Path
import runpy
import sys

base = Path(__file__).resolve().parent.parent
builder = base/"RE-002-node115-clap-usage-link"/"rebuild.py"
roles = base/"RE-002-node115-clap-alloc-roles-link"
for name, checksum in [(builder, "e26781082001e244d934d245c6f14d79683a09751f53a480d1b88fee73a9eaa8"),
                       (roles/"rebuild.py", "79eb6693820f0eb133fe46d684837bad19d53e105239e45db6b39853aa6db5bf"),
                       (roles/"clap.lock", "d078de2fbbd0f822e04e02048316ad026a2a2a7ffcb9c7145636f7cb4ff7ef48")]:
    if sha256(name.read_bytes()).hexdigest() != checksum:
        raise ValueError("changed source "+name.name)
out = Path(sys.argv[1]).resolve()
if out.exists():
    raise ValueError("choose an unused build directory")
runpy.run_path(str(builder))["build"](base, out)
