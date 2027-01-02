"""Exact-extent join of the 176 historic candidates against the pinned registry."""
import argparse
import csv
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path.cwd() / "tools"))
import x86_115 as x

HERE = Path(__file__).resolve().parent
OLD = Path("research/work-items/RE-009-node115-storage-mapped-inventory/inventory.tsv")
COVER = Path("research/catalogue/byte-coverage.json")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PIN = "6f9bde5c78524c3cd3b364d36f8a5bc11c31fc299b3ee4524912f233b2f6b4db"


def windows():
    # Stream the generated aligned windows, including any with different component tags.
    with COVER.open() as stream:
        decoder = json.JSONDecoder()
        chunk = stream.read(1 << 20)
        marker = '"windows":['
        pos = chunk.index(marker)
        head = json.loads(chunk[:pos] + '"windows":[]}')
        assert head["targets"]["node115"]["sha256"] == SHA
        pos += len(marker)
        while chunk[pos] != "]":
            if len(chunk) - pos < 65536:
                chunk, pos = chunk[pos:] + stream.read(1 << 20), 0
            if chunk[pos] == ",":
                pos += 1
            row, pos = decoder.raw_decode(chunk, pos)
            yield row
        assert chunk[pos:].startswith('],"components":')


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def main():
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("requires Python assertions")
    assert digest(OLD) == "38598df93fadd862d65f9eb020247a2e9474d4ee9b44151aa0a75faf9132b6e5"
    assert digest(COVER) == PIN, "use the documented source commit for this historical join"
    image = x.load_image(expected=SHA)
    with OLD.open() as stream:
        observed = {(int(row["start"], 16), int(row["end"], 16)): None
                    for row in csv.DictReader(stream, delimiter="\t")}
    assert len(observed) == 176
    first = Counter()
    for row in windows():
        if row["target"] != "node115":
            continue
        pair = (row["start"], row["end"])
        if row["component"] == "storage" and not row.get("dependency"):
            first.update(dict(windows=1, size=row["bytes"], equal=row["raw_equal_bytes"],
                              raw=int(row["raw_equal"]), qualified=int(row["relocation_qualified"])))
        if pair in observed:
            assert observed[pair] is None
            observed[pair] = row
    assert digest(COVER) == PIN
    print("node115", SHA, "coverage", PIN)
    print("aligned first-party storage", dict(first))
    lines = ["start\tend\tbytes\ttarget_body_sha256\tcomponent\tdependency\tmatch\traw_equal_bytes\tid"]
    size, count = Counter(), Counter()
    for (start, end), row in sorted(observed.items()):
        assert image.exact_fde(start) == (start, end)
        offset = image.offset(start)
        n = end - start
        h = hashlib.sha256(image.blob[offset:offset+n]).hexdigest()
        if row:
            assert h == row["target_body_sha256"] and n == row["bytes"]
            kind = "raw" if row["raw_equal"] else "relocations" if row["relocation_qualified"] else "different"
            record = (row["component"], row.get("dependency", ""), kind, row["raw_equal_bytes"], row["id"])
            bucket = "dependency" if row.get("dependency") else row["component"]
        else:
            record = ("", "", "no-exact-row", "", "")
            bucket = "no-exact-row"
        size[bucket] += n
        count[bucket] += 1
        lines.append("\t".join(map(str, (hex(start), hex(end), n, h, *record))))
    print("inventory", sum(count.values()), "FDEs", sum(size.values()), "bytes")
    for key in sorted(size):
        print(key, count[key], size[key])
    print("no exact aligned row", " ".join(hex(a) for (a, _), row in observed.items() if not row))
    data = ("\n".join(lines) + "\n").encode()
    out = HERE / "inventory.tsv"
    if args.write:
        out.write_bytes(data)
    assert out.read_bytes() == data
    print("inventory.tsv", digest(out))


if __name__ == "__main__":
    main()
