#!/usr/bin/env python3
"""Status of every address named in the #11389 'Original leads' list on the current registry (issue item 3).

Offline. For each lead: the unwind-index entry that starts at it (bound = next indexed start), and every
node115 window in research/catalogue/byte-coverage.json that overlaps that extent, with its
relocation_qualified flag and component. Writes leads.tsv and prints a summary.
"""
import json, pathlib, sys

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from catalogue import authenticated_binary  # noqa: E402
from elf_index import unwind_index, sections  # noqa: E402

LEADS = [
    ("revm", 0x433e7a0), ("revm", 0x4345480), ("revm", 0x29a1290), ("revm", 0x2962aa0), ("revm", 0x54647c0),
    ("revm", 0x4326360), ("revm", 0x29837a0), ("revm", 0x5460930),
    ("h2", 0x151d0f0), ("h2", 0x2a66330), ("h2", 0x2b47cc0), ("h2", 0x2a7c890), ("h2", 0x16ea7c0),
    ("h2", 0x1523050), ("h2", 0x1762510), ("h2", 0x2a73f60), ("h2", 0x2a76af0),
    ("alloy-trie", 0x430d990), ("alloy-trie", 0x141ff10), ("alloy-trie", 0x1441bc0), ("alloy-trie", 0x5bc6d00),
    ("rayon", 0x3b84d00), ("hashbrown", 0x18a0b40), ("indexmap", 0x54f80a0), ("indexmap", 0x550e710),
    ("clap", 0x1630c90), ("clap", 0x1648390), ("idna", 0x2e9ef80), ("jsonrpsee-core", 0x22d02d0),
    ("serde_json", 0x25266c0), ("serde_json", 0x2608420), ("serde_json", 0x2558880), ("serde_json", 0x252d310),
]


# multi-byte nops (x86-64 alignment fill) up to 15 bytes, as emitted by the assembler
NOPS = [b"\x90", b"\x66\x90", b"\x0f\x1f\x00", b"\x0f\x1f\x40\x00", b"\x0f\x1f\x44\x00\x00",
        b"\x66\x0f\x1f\x44\x00\x00", b"\x0f\x1f\x80\x00\x00\x00\x00",
        b"\x0f\x1f\x84\x00\x00\x00\x00\x00"]
PADS = set(NOPS) | {b"\x66" * k + b"\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00" for k in range(6)} | {
    a + b for a in NOPS for b in NOPS}
PADS |= {b"\x66" * k + b"\x2e\x0f\x1f\x84\x00\x00\x00\x00\x00" + n for k in range(6) for n in NOPS}


def main():
    data = authenticated_binary(ROOT, "artifacts/node/115/hl-node")
    _, index = unwind_index(data)
    by_start = {e["start"]: e for e in index}
    text = next(x for x in sections(data) if x["name"] == ".text")

    def tail_is_padding(lo, hi):
        b = data[lo - text["address"] + text["offset"]:hi - text["address"] + text["offset"]]
        return set(b) <= {0xcc, 0x90, 0x00} or b in PADS
    cov = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_text())
    wins = [w for w in cov["windows"] if w["target"] == "node115"]
    out = ["crate\tstart\tbound\tbytes\tstatus\twindows"]
    tally = {}
    nbytes = {}
    for crate, a in LEADS:
        e = by_start.get(a)
        end = e["next_index_upper_bound"] if e else a + 1
        hit = sorted((w for w in wins if w["start"] < end and w["end"] > a), key=lambda w: w["start"])
        covered = sum(min(w["end"], end) - max(w["start"], a) for w in hit)
        if not hit:
            st = "uncompared"
        elif all(w["relocation_qualified"] for w in hit) and covered >= end - a:
            st = "qualified"
        elif all(w["relocation_qualified"] for w in hit) and tail_is_padding(max(w["end"] for w in hit), end):
            st = "qualified"
        elif all(w["relocation_qualified"] for w in hit):
            st = "qualified-part-of-extent"
        else:
            st = "partial"
        if not e:
            st += "(no-unwind-start)"
        tally[st] = tally.get(st, 0) + 1
        nbytes[st] = nbytes.get(st, 0) + (end - a)
        ws = " ".join(f"{w['id']}[{w['component']},{'q' if w['relocation_qualified'] else 'p'},{w['end']-w['start']}]" for w in hit)
        out.append(f"{crate}\t{a:#x}\t{end:#x}\t{end - a}\t{st}\t{ws or '-'}")
    (HERE / "leads.tsv").write_text("\n".join(out) + "\n")
    print("leads", len(LEADS))
    for k in sorted(tally):
        print("status", k, tally[k], "bytes", nbytes[k])
    for line in out[1:]:
        print(line)


if __name__ == "__main__":
    main()
