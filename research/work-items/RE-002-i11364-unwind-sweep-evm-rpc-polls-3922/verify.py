#!/usr/bin/env python3
"""RE-002 #11364 / #3922: unwind records of evm-rpc request polls matched after the seven-window sweep.

Each source packet keeps the compiled FDE program, CIE, personality and LSDA of its poll in records.json
(field `unwind`, written by its own --write build). This ledger rechecks them against #115 and exports
results.tsv for tools/unwind_registry.py. No compiler is needed; --write rewrites results.tsv.
"""
import copy
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind  # noqa: E402
from unwind_registry import frame_digest  # noqa: E402

PACKETS = ("RE-011-node115-evm-rpc-identity-batch-12", "RE-011-node115-evm-rpc-identity-batch-13",
           "RE-011-node115-evm-rpc-identity-batch-14", "RE-011-node115-evm-rpc-identity-batch-15",
           "RE-011-node115-evm-rpc-identity-batch-16", "RE-011-node115-evm-rpc-identity-batch-17",
           "RE-011-node115-evm-rpc-identity-batch-19", "RE-011-node115-evm-rpc-identity-batch-20",
           "RE-011-node115-evm-rpc-identity-batch-21", "RE-011-node115-evm-rpc-identity-batch-22")
HEADER = "start\tpacket\tresult\trecord\tsymbol"
BYTES = ("cfa", "cie", "lsda")


def decode(rec):
    return {f: bytes.fromhex(rec[f]) if f in BYTES and rec[f] is not None
            else tuple(rec[f]) if f == "types" and rec[f] is not None else rec[f] for f in unwind.FIELDS}


def load():
    return [(p, r) for p in PACKETS
            for r in json.loads((HERE.parent / p / "records.json").read_text())["records"]]


def rows(target, records):
    assert len({r['start'] for _, r in records}) == len(records), 'duplicate poll start'
    out = [HEADER]
    for packet, rec in records:
        start = rec["start"]
        unwind.require(target.fdes[start]["end"] == rec["end"], "FDE extent")
        frame, want = decode(rec["unwind"]["compiled"]), target.frame(start)
        result = unwind.cause(frame, want)
        unwind.require(result in ("equal", "padding") and result == rec["unwind"]["result"], "verdict")
        unwind.require((frame_digest(frame) == frame_digest(want)) == (result == "equal"), "digest")
        out.append(f"{start:x}\t{packet}\t{result}\t{frame_digest(frame)}\t{rec['id']}")
    return "\n".join(out) + "\n"


def controls(target, records):
    names = []
    for name in ("cfa", "lsda", "range"):
        bad = copy.deepcopy(records)
        c = bad[0][1]["unwind"]["compiled"]
        if name == "range":
            c[name] += 1
        else:
            b = bytearray.fromhex(c[name])
            b[len(b) // 2] ^= 1
            c[name] = b.hex()
        try:
            rows(target, bad)
        except Exception:
            names.append(name)
    unwind.require(names == ["cfa", "lsda", "range"], f"accepted corruption: {names}")
    return names


def main():
    target, records = unwind.load_target(), load()
    text = rows(target, records)
    if "--write" in sys.argv:
        (HERE / "results.tsv").write_text(text)
    unwind.require((HERE / "results.tsv").read_text() == text, "results.tsv drift")
    print(f"PASS: {len(records)} poll unwind records recheck; controls rejected: {controls(target, records)}")


if __name__ == "__main__":
    main()
