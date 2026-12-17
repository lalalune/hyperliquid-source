"""Join the multisig dispatch slots and the #115 paired EIP-712 field inventory."""
import importlib.util
import json
from pathlib import Path
import re
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-010-i3912-multisig-payload-match"
sys.path.insert(0, str(PRIOR))
from verify import require, model

spec = importlib.util.spec_from_file_location(
    "signed115", HERE.parent / "RE-005-node115-action-signing/verify.py")
signed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signed)

FIELDS = {
    "address": ("Address", "[67;20]"),
    "bool": ("bool", "true"),
    "uint32": ("u32", "0xfedcba98"),
    "uint64": ("u64", "0x123456789"),
    "category": ("ProposalCategory", "ProposalCategory::Electoral"),
    "addressEncoding": ("AddressEncoding", "if sample & 32 == 0 "
                        "{AddressEncoding::Hex} else {AddressEncoding::Base58}"),
    "bytes": ("Bytes", "if sample & 16 == 0 {Bytes::new()} "
              "else {Bytes::from_static(&[0,1,255,128,66])}"),
    "agentName": ("Option<String>", 'if sample == 2 {None} else '
                  '{Some(string(sample,0,"agentName"))}'),
}


def inputs():
    layouts = signed.layouts()
    schema = (ROOT / "src/action-wire/src/user.rs").read_text()
    variants = {int(i): name for name, i in re.findall(r"^    (\w+)\((\d+)\) \{", schema, re.M)}
    parent = json.loads((PRIOR / "records.json").read_bytes())
    require(parent["target_sha256"] == signed.TARGET == model.SHA256, "target")
    fixed = json.loads((HERE.parent / "RE-010-i3912-payload-fixed-checks/records.json").read_bytes())
    require(fixed["target_sha256"] == model.SHA256, "fixed family target")
    known = {r["index"]: r["start"] for r in fixed["records"]}
    rows = []
    for entry in parent["records"][0]["relocations"]:
        start = entry.get("got_callee")
        if not start:
            continue
        i = int(entry["symbol"].split("route_")[1].split("17h")[0])
        if i in known:
            require(known.pop(i) == start, "fixed receiver")
            continue
        key = variants[i]
        _, cid, direct = layouts[key, False]
        wrapper, pcid, payload = layouts[key, True]
        require(cid == pcid and set(payload) == set(direct) | {"payloadMultiSigUser", "outerSigner"},
                "paired layouts")
        fields = {k: k if k in FIELDS else kind for k, (kind, _) in direct.items()
                  if k not in ("nonce", "time", "hyperliquidChain")}
        names = [k for k, v in fields.items() if v in ("string", "agentName")]
        count = {1: 3, 75: 64}.get(i, 1 << len(names))
        rows.append(dict(index=i, action=key, start=start, slot=entry["destination"], cid=cid,
                         direct={k: v[1] for k, v in direct.items()}, fields=fields, strings=names,
                         payload={k: v[1] for k, v in payload.items()}, wrapper=wrapper, samples=count))
    require(not known and sorted(r["index"] for r in rows) == [1,29,40,48,49,51,53,54,69,75],
            "complement of fixed-size calls")
    return rows


def source(rows):
    code = (HERE / "receivers.rs").read_text()
    for name in ("ChainSelector", "ProposalCategory", "AddressEncoding"):
        path = "user" if name == "AddressEncoding" else "eip712"
        text = (ROOT / f"src/action-wire/src/{path}.rs").read_text()
        code += "\n" + re.search(r"#\[derive\(Clone, Copy, Debug, PartialEq, Eq\)\]\n"
                                 r"(?:#\[repr\(u8\)\]\n)?pub enum " + name + r" \{[^}]+\}", text).group()
    calls = []
    for row in rows:
        i = row["index"]
        args = []
        for k, kind in row["fields"].items():
            if kind == "string":
                bit = row["strings"].index(k)
                ty, sample = "Text", f'Text(string(sample,{bit},"{k}"))'
            else:
                ty, sample = FIELDS[kind]
            args.append(f"{k}:{ty}={sample}")
        code += f"\nreceiver!(mod_{i},check_{i},{i},{row['samples']},sample,[{','.join(args)}]);"
        calls.append(f"mod_{i}::cases();")
    return code + "\nfn main(){" + "".join(calls) + "}"
