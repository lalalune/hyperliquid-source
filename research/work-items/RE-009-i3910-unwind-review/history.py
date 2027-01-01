"""Cross-check earlier measurements after the independent compiler records are fixed."""
from collections import defaultdict
import csv
import io

from archives import read
from scope import WI, require
from unwind_registry import frame_digest
import unwind_compare_115 as elf

BULK = "RE-002-node115-unwind-comparison"
COMMON = [BULK, "RE-002-i11364-unwind-sweep-w1", "RE-002-i11364-unwind-sweep-storage",
          "RE-002-i11364-build-variants"]
SPECIAL = [
    "RE-009-i3910-storage-dec24-block-write-unwind",
    "RE-009-i3910-storage-dec24-unwind",
    "RE-009-i3910-storage-dec24-unwind-wave2",
    "RE-009-i3910-storage-dec24-unwind-wave3",
    "RE-009-i3910-storage-dec24-unwind-wave4",
    "RE-009-node115-storage-4of4-dec24-unwind-wave2",
    "RE-009-node115-storage-4of4-dec24-unwind-wave3",
    "RE-009-node115-storage-unwind-closure-dec24",
]


def load(packet, name="results.tsv"):
    return csv.DictReader(io.StringIO(read(WI / packet / name).decode()), delimiter="\t", strict=True)


def earlier(frames, counts):
    providers = {r["id"]: r["name"] for r in load(BULK, "harnesses.tsv")}
    symbols = dict(csv.reader(io.StringIO(read(WI / BULK / "symbols.tsv").decode()), delimiter="\t", strict=True))
    hits = defaultdict(list)
    primary = {}
    for packet in COMMON + SPECIAL:
        for row in load(packet):
            va = int(row["start"], 16)
            if va not in frames:
                continue
            rec, ident = frames[va], row["record"]
            if row["result"] == "equal":
                require(ident == frame_digest(rec), "earlier equal record")
                mode = "equal"
            else:
                # Direction test for earlier digest-only reports. Never take this
                # alternate digest preimage as a candidate compiler record.
                require(row["result"] == "padding", "uncategorized earlier result")
                data = rec["cfa"]
                if elf.trimmed(data) != data:
                    alt = elf.trimmed(data)
                    mode = "shorter4"
                else:
                    alt = data + bytes(4)
                    mode = "longer4"
                require(frame_digest(dict(rec, cfa=alt)) == ident, "earlier padding digest")
            if packet in SPECIAL:
                require(int(row["fde_bytes"]) == 16 + len(rec["cfa"]) and
                        int(row["lsda_bytes"]) == len(rec["lsda"] or b"") and
                        int(row["code_bytes"]) == rec["range"], "earlier extents")
            elif va not in primary or mode == "equal":
                primary[va] = mode
            provider = row["build"] if "build" in row else row["harness"]
            symbol = row["symbol"]
            if packet == BULK:
                provider, symbol = providers[provider], symbols[symbol]
            hits[va].append((packet, mode, ident, provider, symbol))
            counts["history_" + mode] += 1
    require(set(frames) - set(hits) == {0x23702c0, 0x2a978d0, 0x51eb190}, "unexpected historical gap")
    require(all(any(h[1] == "equal" for h in rows) for rows in hits.values()), "no historical equal result")
    counts["primary_equal"] = sum(m == "equal" for m in primary.values())
    counts["primary_padding"] = len(primary) - counts["primary_equal"]
    counts["primary_missing"] = len(frames) - len(primary)
    counts["history_starts"] = len(hits)
    return hits
