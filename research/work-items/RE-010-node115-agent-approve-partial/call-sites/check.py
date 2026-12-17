"""Replay the three observed links and exercise corruption controls offline."""
from pathlib import Path
import hashlib
import json
from linked_calls import check_calls

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def reject(start, original, changed):
    try:
        check_calls(start, original, changed)
    except ValueError:
        return
    raise ValueError("accepted corrupt link")


def replay(packet, filename):
    archived = (packet / "body.bin").read_bytes()
    doc = json.loads((packet / "records.json").read_bytes())
    start = doc["fde"]["start"]
    if doc["target_sha256"] != SHA or doc["source_body_sha256"] != digest(archived):
        raise ValueError("stale evidence")
    new = (HERE / filename).read_bytes()
    diff = check_calls(start, archived, new)
    print(hex(start), filename, len(new), digest(new))
    for pc, old, fresh, a, b in diff:
        print(f"{pc:#x} {old} {fresh} {a:+#x} -> {b:+#x}")
    reject(start, archived, new[:-1])
    reject(start, archived[:-1] + bytes([archived[-1] ^ 1]), new)
    for i in range(len(new)):
        damaged = bytearray(new)
        damaged[i] ^= 1
        reject(start, archived, damaged)
    print("rejected", len(new), "single-byte changes, truncated input, corrupt archive")


if __name__ == "__main__":
    if digest((ROOT / "artifacts/node/115/hl-node").read_bytes()) != SHA:
        raise ValueError("wrong #115 binary")
    print("node #115", SHA)
    replay(HERE.parent, "primary.bin")
    for file in ("named.bin", "named5.bin"):
        replay(HERE.parents[1] / "RE-010-node115-agent-named-approve-partial", file)
