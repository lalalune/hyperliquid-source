"""Retest registered RPC readers without a serde_json location translation."""
from pathlib import Path
import struct
import sys

ITEMS = Path("research/work-items")
sys.path.insert(0, str(ITEMS / "RE-002-node115-elf-json-struct-readers"))
sys.path.insert(0, str(ITEMS / "RE-011-i3922-named-readers"))
import replay as readers
import compare as frames
from replay import require, digest


def candidates(directory):
    selected = {}
    for group, addresses in (("named", frames.NUMBER), ("hash", frames.HASH)):
        for m in readers.Objects(directory / group / "objects").functions():
            a = readers.stated(m["role"])
            if a in addresses and m["role"].startswith(readers.READER):
                require(a not in selected, "duplicate candidate")
                selected[a] = m
    require(selected.keys() == frames.NUMBER | frames.HASH, "incomplete")
    return selected


def check(first, second):
    require(first.resolve() != second.resolve(), "use separate builds")
    models = candidates(first)
    require(models == candidates(second), "build drift")
    windows = frames.registry()
    image = readers.Image()
    readers.EARLIER.clear()
    print(readers.SHA, "serde_json 1.0.152", "unadjusted")
    count = 0
    for a, m in sorted(models.items()):
        w = windows[a]
        body = bytes.fromhex(m["body"])
        require(digest(body) == w["source"]["body_sha256"], "registered source")
        code = image.read(a, image.fdes[a]-a, ".text")
        require(digest(code) == w["target_body_sha256"], "registered target")
        require(readers.match(m, code, a, image) is not None, "constant or code mismatch")
        refs = []
        for f in m["fields"]:
            if "location" not in f:
                continue
            p = f["offset"]
            dest = a + p + 4 + struct.unpack_from("<i", code, p)[0]
            file, line, col = f["location"]
            require(not readers.located([file, line+1, col], dest, image), "bad line accepted")
            refs.append(f"{p:#x}->{dest:#x} {file}:{line}:{col}")
        require(len(refs) > 0, "no locations")
        print(hex(a), len(body), digest(body), *refs)
        count += len(refs)
    print(len(models), "existing FDEs", count, "locations and controls")


if __name__ == "__main__":
    check(*map(Path, sys.argv[1:]))
