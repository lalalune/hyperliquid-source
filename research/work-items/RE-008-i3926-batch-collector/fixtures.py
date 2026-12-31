"""Project the existing static batch cases onto valid Rust-owned row layouts."""
from collections import Counter
import struct
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
import consensus_block_batch_115 as source


def export(path):
    stats = Counter()
    with path.open("wb") as file:
        for case in source.all_cases(stop=source.COUNT):
            items, known = case["items"], case["known"]
            if known.get("damage"):
                stats["unsorted_fixture"] += 1
                continue
            if any(row["ccap"] == source.MINW or row["block"]["hcap"] == source.MINW for row in items):
                stats["niche_fixture"] += 1
                continue
            _, _, counts, _, _, labels = source.spec_batch(case)
            stats["batches"] += 1
            stats[known["kind"]] += 1
            stats.update(labels)
            keys = case["kkeys"]
            if keys != sorted(set(keys)):
                raise ValueError("key order")
            file.write(struct.pack("<QBHBBB", case["T"], known["kind"] == "tree", len(keys),
                                   known.get("head", 0), known.get("cap", 0), len(items)))
            file.write(b"".join(keys))
            remaining = iter(counts)
            for i, (row, label) in enumerate(zip(items, labels, strict=True)):
                block = row["block"]
                kind = block["a"] == source.SENT
                status = 255
                if label not in ("stale", "known_kept"):
                    output, error, _, _ = source.wrapper_model(case, i)
                    status = 0 if output is not None else (error[0] if error[0] in (16, 19, 32) else 1)
                    stats[f"callback_{status}"] += 1
                emit = {"known_kept": 1, "admitted": 2}.get(label, 0)
                file.write(row["hash"])
                file.write(struct.pack("<BQQBBB", kind, block["t1"], block["t2"], status, emit, row["clen"]))
                for before in row["arcs"]:
                    file.write(bytes((before, next(remaining))))
            if next(remaining, None) is not None:
                raise ValueError("unused Arc count")
    return dict(sorted(stats.items()))
