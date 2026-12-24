"""Offline comparison of three RocksDB windows and the refresh decision pins."""
import csv
import hashlib
import json
from pathlib import Path
import struct


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(ok, what):
    if not ok:
        raise ValueError(what)


packet = Path(__file__).resolve().parent
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
windows = (
    ("text-tail", 0x5eee570, 0x5eee57c, 267629, "SkippedCollection"),
    ("source-link", 0x5eef380, 0x5eef853, 1540474, "BeginCollection"),
    ("source-link", 0x5eef8a0, 0x5eefd49, 1541782, "CollectCacheEntryStats"),
)
with target.open("rb") as elf:
    check(hashlib.file_digest(elf, "sha256").hexdigest() == digest, "wrong ELF")
    print("node115", digest)
    elf.seek(0)
    hdr = elf.read(64)
    phoff, = struct.unpack_from("<Q", hdr, 32)
    size, count = struct.unpack_from("<HH", hdr, 54)
    text = []
    for i in range(count):
        elf.seek(phoff + i * size)
        kind, flags, offset, addr, _, length = struct.unpack("<IIQQQQ", elf.read(40))
        if kind == 1 and flags & 1:
            text.append((addr, addr + length, offset))
    with (packet / "pins.tsv").open() as f:
        rows = list(csv.DictReader(f, delimiter="\t"))
    matched = 0
    total = 0
    for group, start, end, src, symbol in windows:
        [off] = [pos + start - a for a, b, pos in text if a <= start < end <= b]
        elf.seek(off)
        raw = elf.read(end - start)
        base = Path("research/work-items") / ("RE-002-node115-rocksdb-snappy-" + group)
        with (base / "linked-comparison.json").open() as records:
            [entry] = [json.loads(line.rstrip(",\n")) for line in records
                       if f'"start":{start},' in line]
        check((entry["end"], entry["offset"], entry["sha256"]) ==
              (end, src, sha(raw)), symbol + " bounds or hash")
        check(symbol in entry["builds"][0]["symbol"], symbol)
        with (base / "linked-code.bin").open("rb") as linked:
            linked.seek(src)
            check(linked.read(len(raw)) == raw, symbol + " source-linked mismatch")
        n = 0
        for row in rows:
            va = int(row["va"], 16)
            if start <= va < end:
                want = bytes.fromhex(row["hex"])
                check(want and raw[va-start:va-start+len(want)] == want, row["va"])
                n += 1
        print(symbol, hex(start), hex(off), len(raw), sha(raw), n, "pins")
        matched += n
        total += len(raw)
    check(matched == len(rows) == 49, "incomplete pins")
    print(total, "raw source-linked bytes equal,", matched, "pins match")
