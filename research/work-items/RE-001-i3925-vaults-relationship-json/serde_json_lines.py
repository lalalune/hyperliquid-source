"""Which vendored serde_json source fits the panic locations #115 holds for z_vendor/serde_json?

A version fits a location when the recorded column lies inside the recorded line of that file.
"""
import struct
from packet import ROOT, Target

VERSIONS = [("1.0.151", "research/work-items/RE-007-node115-dex-registry-identity-batch-6/harness/vendor/serde_json-1.0.151"),
            ("1.0.152", "src/global-constants/vendor/serde_json-1.0.152"),
            ("1.0.154", "src/node-runtime/vendor/serde_json-1.0.154"),
            ("1.0.157", "src/node115-db/vendor/serde_json-1.0.157")]
t, sites = Target(), set()
va, _, size, _ = t.sec[".data.rel.ro"]
for a, d in t.rel.items():
    if va <= a < va + size - 24:
        n, line, col = struct.unpack("<QII", t.read(a + 8, 16))
        if 8 < n < 300:
            path = t.read(d, n)
            if b"/z_vendor/serde_json/src/" in path and path.endswith(b".rs"):
                sites.add((path.decode().split("/serde_json/")[1], line, col))
print(len(sites), "distinct locations")
for version, root in VERSIONS:
    miss = []
    for f, line, col in sorted(sites):
        text = (ROOT / root / f).read_text().split("\n")
        if line > len(text) or col > len(text[line - 1]):
            miss.append("%s:%d:%d" % (f, line, col))
    print(version, "fits", len(sites) - len(miss), "misses", len(miss), miss[:6])
