"""Read sparse masks from interpreted #115 builders, then vary the archive row."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "RE-011-i3922-get-logs-scan"))
import scan

image = scan.x.load_image()
assert image.relative()[0x64e21c8] == 0x16bffa0
receipts = [[dict(address=2, topics=[4, 3, 2, 1])],
            [dict(address=1, topics=[1, 2, 3, 4]), dict(address=3, topics=[1, 2, 3])]]


def poll(name, addresses, topics, header):
    harness = scan.Scan(image)
    m = harness.m
    step = m.step
    masks, visits = [], []

    def trace(row):
        if row.va == 0x16bffa0:
            visits.append(row.va)
        if row.va == 0x2a2de09 and name == "probe":
            base = m.regs[scan.x.R12]
            mem = m.memory
            outer = mem.read(base + 0x5f0, 8)
            for vec in [base + 0x5d0] + [outer + 24*i for i in range(4)]:
                assert mem.read(vec + 16, 8) == 1
                masks.append(int.from_bytes(mem.bytes_at(mem.read(vec + 8, 8), 256), "big"))
        return step(row)

    m.step = trace
    block = dict(receipts=receipts, bloom=header.to_bytes(256, "big").hex())
    result = harness.run({"name": name, "from": 100, "to": 100, "blocks": {"100": block},
                          "addresses": addresses, "topics": topics})
    assert result["outcome"] == "logs"
    indexes = [(l["transaction_index"], l["log_index"]) for l in result["logs"]]
    return masks, len(visits), indexes


positions = [[1], [2], [3], [4]]
masks, visits, indexes = poll("probe", [1], positions, 0)
assert len(masks) == 5 and all(m.bit_count() == 3 for m in masks)
assert (visits, indexes) == (0, [])
full = sum(masks)
assert full.bit_count() == 15


def check(name, header, addresses=[1], topics=positions):
    _, count, pairs = poll(name, addresses, topics, header)
    bits = [str(i) for i in range(2048) if header >> i & 1]
    fields = [",".join(map(str, group)) for group in [addresses] + topics]
    print(name, ",".join(bits), *fields, count, ",".join(f"{a}/{b}" for a, b in pairs) or "-", sep="\t")


check("exact", full)
for i in range(2048):
    if full >> i & 1:
        check(f"clear-{i}", full ^ (1 << i))
check("extra", full | 1 | (1 << 2047))
check("reverse-bytes", int.from_bytes(full.to_bytes(256, "big"), "little"))
check("alternatives", full, [9, 1], [[7, 1], [], [], [4, 8]])
check("wildcards", 0, [], [[], [], [], []])
check("last-only", masks[4], [], [[], [], [], [4]])
check("wrong-position", masks[4], [], [[4], [], [], [4]])
check("address-only", masks[0], [1], [[], [], [], []])
check("topic-only", masks[1], [], [[1], [], [], []])
check("no-address-bits", full ^ masks[0])
check("missing-middle", full ^ masks[2], [], positions)
