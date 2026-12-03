"""Compose the node 115 checkpoint sort for multi-level pivot samples."""
import hashlib
from pathlib import Path
import random
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(HERE.parent / "RE-009-node115-checkpoint-large-sort-ninther"))
from elf_index import unwind_index
from fde_extents import eh_frame_records
from verify_ties import TARGET, by_rank, from_conditions, pivot


def check_target():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert hashlib.sha256(data).hexdigest() == TARGET
    sections, index = unwind_index(data)
    indexed = {(r["start"], r["fde"]) for r in index}
    extents = {(f["start"], f["end"]) for f in eh_frame_records(data, sections)[1]
               if (f["start"], f["fde"]) in indexed}
    text = next(s for s in sections if s["name"] == ".text")
    bias = text["address"] - text["offset"]
    # Full extents cover both partition comparisons, their paired/scalar tails,
    # the initial budget, the predecessor handoff, and the entire fallback.
    for start, end, digest in [
        (0x1550340, 0x15503e7, "389102665a16da2afd6340e15305bbdd7a091a4cd19485049caffe36239cc798"),
        (0x15504d0, 0x155062b, "de85b551c17d62cd5985bc72ff51cffea991a5b83f890c0fac7383ac6d271304"),
        (0x1550630, 0x15506c7, "2a21308205827547cb72d80c93aae9941535a5c9889f6ce2af62f7c8d1646618"),
        (0x15506d0, 0x15509ec, "5cebbecf71aca7b212c222a4d03f9bfd71ed5e7cb83378d7cbba50f321594d0d"),
    ]:
        assert (start, end) in extents
        assert hashlib.sha256(data[start-bias:end-bias]).hexdigest() == digest

    # Tail jump at 0x15509e4 uses the relocated pointer, not a direct rel32.
    jump = data[0x15509e4-bias:0x15509ea-bias]
    assert jump[:2] == b"\xff\x25"
    slot = 0x15509ea + int.from_bytes(jump[2:], "little", signed=True)
    rela = next(s for s in sections if s["name"] == ".rela.dyn")
    entries = struct.iter_unpack("<QQq", data[rela["offset"]:rela["offset"] + rela["size"]])
    assert [(info, target) for address, info, target in entries if address == slot] == [(8, 0x1550630)]


def heap_order(words):
    """Build a max heap, then exchange its root with each shrinking last slot."""
    items = words.copy()
    size = len(items)
    for turn in reversed(range(size + size // 2)):
        parent = max(turn - size, 0)
        if turn < size:
            items[0], items[turn] = items[turn], items[0]
        limit = min(turn, size)
        child = 2 * parent + 1
        while child < limit:
            if child + 1 < limit and items[child] < items[child + 1]:
                child += 1
            if items[parent] >= items[child]:
                break
            items[parent], items[child] = items[child], items[parent]
            parent = child
            child = 2 * parent + 1
    return items


def rotated_partition(words, slot, equal=False):
    """Carry the second word across the prefix rotation, as in both native loops."""
    items = words.copy()
    items[0], items[slot] = items[slot], items[0]
    key, saved = items[:2]
    count = 0
    for index in range(2, len(items)):
        word = items[index]
        items[index - 1] = items[1 + count]
        items[1 + count] = word
        count += (word <= key) if equal else (word < key)
    items[-1] = items[1 + count]
    items[1 + count] = saved
    count += (saved <= key) if equal else (saved < key)
    items[0], items[count] = items[count], items[0]
    return items, count, key


def walk(words, prior, budget):
    if prior is not None:
        assert all(word >= prior for word in words)
    if len(words) < 33:
        return sorted(words)  # Contract of the small-sort tail at 0x1550703.
    if budget == 0:
        return heap_order(words)

    slot = pivot(words, from_conditions)
    key = words[slot]
    if prior is not None and prior >= key:
        items, count, _ = rotated_partition(words, slot, equal=True)
        assert prior == key and all(word == key for word in items[:count + 1])
        assert all(word > key for word in items[count + 1:])
        return items[:count + 1] + walk(items[count + 1:], None, budget - 1)

    items, count, _ = rotated_partition(words, slot)
    assert all(word < key for word in items[:count])
    assert all(word >= key for word in items[count + 1:])
    left = walk(items[:count], prior, budget - 1)
    right = walk(items[count + 1:], key, budget - 1)
    return left + [key] + right


def entry(words):
    if all(b >= a for a, b in zip(words, words[1:])):
        return words.copy()
    if all(b < a for a, b in zip(words, words[1:])):
        return words[::-1]
    return walk(words, None, 2 * (len(words).bit_length() - 1))


def main():
    check_target()
    words = [(37 * i + 13) % 512 for i in range(512)]
    # Reproduce the previous model's single expansion. All 512 words differ.
    top = (0, 256, 448)
    one_level = by_rank(words, [by_rank(words, (i, i + 32, i + 56)) for i in top])
    slot = pivot(words, from_conditions)
    assert (one_level, words[one_level]) == (504, 229)
    assert slot == pivot(words, by_rank) == 256 and words[slot] == 269
    _, rank, key = rotated_partition(words, slot)
    assert rank == key == 269 and entry(words) == list(range(512))
    print("512 mixed distinct heights: first partition key 269 at rank 269 (one-level model: 229)")

    rng = random.Random(115)
    maximum = 2**64 - 1
    cases = 0
    for size in (511, 512, 513, 1023, 1024, 4095, 4096, 4097, 8193):
        increasing = list(range(size))
        shuffled = increasing.copy()
        rng.shuffle(shuffled)
        for sample in (increasing, increasing[::-1], shuffled,
                       [rng.getrandbits(64) for _ in increasing],
                       [rng.choice((0, 1, 2**63, maximum)) for _ in increasing]):
            assert entry(sample) == sorted(sample)
            assert walk(sample, None, 0) == sorted(sample)
            cases += 1
    print(f"{cases} ordered, reversed, mixed and duplicate-rich cases agree with unsigned sorting")


if __name__ == "__main__":
    main()
