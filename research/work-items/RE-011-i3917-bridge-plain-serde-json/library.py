"""library.py CRATE_DIR...: digests of every file of a published .crate archive (from cargo's offline cache), for library.sha256."""
import hashlib
import sys
import tarfile
from pathlib import Path

for arg in sys.argv[1:]:
    data = Path(arg).read_bytes()
    print(hashlib.sha256(data).hexdigest() + "  " + Path(arg).name)
    with tarfile.open(arg) as tar:
        for m in sorted(tar.getmembers(), key=lambda m: m.name):
            if m.isfile():
                print(hashlib.sha256(tar.extractfile(m).read()).hexdigest() + "  " + m.name)
