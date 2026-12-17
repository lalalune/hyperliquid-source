"""Rebuild excerpts.tsv: download each crate that a committed Cargo.lock pins, check its checksum, copy the cited lines."""
import hashlib, io, re, sys, tarfile, urllib.request
from check import PACKET, ROOT, VERSIONS, target_locations


def main():
    pins = dict()
    for p in ROOT.glob("**/Cargo.lock"):
        for n, v, c in re.findall(r"name = \"([^\"]+)\"\nversion = \"([^\"]+)\"\nsource = \"registry[^\n]+\nchecksum = \"([0-9a-f]+)\"",
                                  p.read_text()):
            pins[n, v] = c
    locs, rows, used = target_locations(), [], []
    for crate, versions in sorted(VERSIONS.items()):
        for v in versions:
            url = "https://static.crates.io/crates/%s/%s-%s.crate" % (crate, crate, v)
            req = urllib.request.Request(url, headers=dict([("User-Agent", "crate-fetch")]))
            blob = urllib.request.urlopen(req, timeout=60).read()
            if hashlib.sha256(blob).hexdigest() != pins[crate, v]:
                raise ValueError("checksum differs from the lockfile: " + url)
            used.append("%s  %s-%s.crate" % (pins[crate, v], crate, v))
            tar = tarfile.open(fileobj=io.BytesIO(blob))
            for file, line in sorted(set((f, n) for _, c, f, n, _ in locs if c == crate)):
                try:
                    text = tar.extractfile("%s-%s/%s" % (crate, v, file)).read().decode().split("\n")
                except KeyError:
                    text = []
                rows.append((crate, v, file, str(line), text[line - 1] if line <= len(text) else ""))
    (PACKET / "excerpts.tsv").write_text("crate\tversion\tfile\tline\ttext\n" + "".join("\t".join(r) + "\n" for r in rows))
    (PACKET / "crates.sha256").write_text("\n".join(used) + "\n")


if __name__ == "__main__":
    sys.exit(main())
