"""Instantiate the fixed-size, non-owning multisig actions from #115 field records."""
import csv
import json
from pathlib import Path
import re
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-010-i3912-multisig-payload-match"
sys.path.insert(0, str(PRIOR))
from verify import require

# Rust field type, Rust sample expression, corresponding bytes in the record.
TYPES = {
    "uint64/plain": ("u64", "0xfeedface", struct.pack("<Q", 0xfeedface)),
    "bool/plain": ("bool", "true", b"\1"),
    "bytes32/plain": ("Word", "[7, 8, 9, 10]", struct.pack("<4Q", 7, 8, 9, 10)),
    "address/plain": ("Address", "[67;20]", bytes([67])*20),
    "choice": ("VoteChoice", "VoteChoice::Abstain", b"\2"),
    "abstraction": ("AbstractionKind", "AbstractionKind::PortfolioMargin", b"\4"),
}


def inputs():
    path = HERE.parent / "action-wire-signing-digest-115"
    with (path / "layouts.tsv").open() as f:
        layouts = list(csv.DictReader(f, delimiter="\t"))
    with (path / "actions.tsv").open() as f:
        actions = list(csv.DictReader(f, delimiter="\t"))
    schema = (ROOT / "src/action-dispatch/src/dispatch.rs").read_text()
    variants = re.findall(r"^\s+(\d+) (\w+)\(", schema, re.M)[:92]
    require([int(n) for n, _ in variants] == list(range(92)), "action indices")
    parent = json.loads((PRIOR / "records.json").read_text())["records"][0]
    rows = []
    for entry in parent["relocations"]:
        start = entry.get("got_callee")
        if not start:
            continue
        i = int(entry["symbol"].split("route_")[1].split("17h")[0])
        if i not in (11, 34, 50, 61, 62, 63, 73, 76, 77, 85):
            continue
        key = variants[i][1]
        item = dict(index=i, action=key, start=start, slot=entry["destination"])
        for multi in (False, True):
            a, = [r for r in actions
                  if r["action"] == key and ("outerSigner" in r["encode_type"]) == multi]
            require(a["cid_offset"] == "0x0", "chain id")
            if multi:
                item["wrapper"] = int(a["wrapper"], 16)
            fields = [r for r in layouts if r["wrapper"] == a["wrapper"]]
            require(fields and all(r["status"] == "ok" for r in fields), "observed layout")
            item["payload" if multi else "direct"] = {
                r["field"]: int(r["record_offset"], 16) for r in fields
            }
            if not multi:
                item["fields"] = {
                    r["field"]: (r["field"] if r["type_kind"] == "string/enum" else r["type_kind"])
                    for r in fields if r["field"] not in ("nonce", "hyperliquidChain")
                }
        rows.append(item)
    require(len(rows) == 10, "ten fixed-size receivers")
    return rows


def source(rows):
    selectors = (ROOT / "src/action-wire/src/eip712.rs").read_text()
    code = (HERE / "receivers.rs").read_text()
    for name in ("ChainSelector", "AbstractionKind", "VoteChoice"):
        code += "\n" + re.search(r"#\[derive\(Clone, Copy, Debug, PartialEq, Eq\)\]\n"
                                r"#\[repr\(u8\)\]\npub enum " + name + r" \{[^}]+\}", selectors).group()
    calls = []
    for row in rows:
        i = row["index"]
        fields = ", ".join(f"{field}:{TYPES[k][0]}={TYPES[k][1]}"
                           for field, k in row["fields"].items())
        code += f"\nreceiver!(check_{i}, {i}, [{fields}]);"
        calls.append(f"check_{i}::cases();")
    return code + "\npub fn exercise(){" + "".join(calls) + "}"
