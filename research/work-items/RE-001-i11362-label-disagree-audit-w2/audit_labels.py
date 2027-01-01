#!/usr/bin/env python3
"""Binary-grounded audit of all `label and component disagree` windows in node #115.

Part of issue #11362 (Slice 2). Goes beyond label_review.py (which only checked COUNTED derive strings
and direct 2-element name tables) by inspecting:
  1. Direct .rodata field/variant string literals loaded by Serialize/Deserialize bodies.
  2. 1-hop and 2-hop callee `.data.rel.ro` relocated variant-name tables (extending the
     RE-001-node115-chain-decoder-owners method to all Chain / SignatureTrackerName / MarginMode /
     Hip3CrossMarginTradingMode / Hip3SubDeployerActionVariant / Time / GossipPriorityGasAuctionChange
     decoders).
  3. Prose caller-file false positives in `owners.Rules.label_subject()`.
  4. Ambiguous struct names shared across components (`UserData` in orderbook vs risk).

Usage:
  python3 audit_labels.py             generate label-disagree-audit.tsv and summary.json
  python3 audit_labels.py --check     recompute at summary.json registry_commit and verify exact match
  python3 audit_labels.py --self-test run deterministic negative / corruption controls
"""
import argparse
import collections
import csv
import io
import json
import re
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
OWNERS_DIR = ROOT / "research/work-items/RE-001-node115-function-owners"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(OWNERS_DIR))
import decode  # noqa: E402
import features  # noqa: E402
import owners  # noqa: E402

# Verified field-key / variant-literal signatures in .rodata for types whose Serialize/Deserialize
# bodies omit the COUNTED "struct T with N elements" string.
TYPE_FIELD_SIGNATURES = {
    "Template": ({"keywordToHint", "nameAndDescription", "parent", "question"}, "component:exchange"),
    "RateCurve": ({"kink_utilization"}, "component:exchange"),
    "RawMarginTable": ({"description", "marginTiers"}, "component:risk"),
    "Hip3SchemaInput": ({"fullName", "oracleUpdater"}, "component:dex-registry"),
    "Hip3SubDeployerActionVariant": ({"Hip3StarSubDeployerVariant", "modifyApproval"}, "component:dex-registry"),
    "CancelByCloid": ({"asset", "cloid"}, "component:orderbook"),
    "UnvalidatedAnnotation": ({"category", "description", "displayName", "keywords"}, "component:exchange"),
    "Trigger": ({"triggerPx"}, "component:orderbook"),
    "CValidatorProfile": ({"NodeIp", "description", "name", "signer"}, "component:staking"),
    "TokenSpec": ({"TokenName"}, "component:assets"),
    "RegisterAssetRequest": ({"coin", "marginTableId", "oraclePx"}, "component:assets"),
    "RegisterAssetRequest2": ({"coin", "marginMode", "marginTableId", "oraclePx"}, "component:assets"),
    "EvmContract": ({"address", "evm_extra_wei_decimals"}, "component:evm"),
    "Hip3DeployerFee": ({"growthMode", "scale"}, "component:dex-registry"),
}

# Verified 1-hop / 2-hop callee variant-name table signatures that identify the TRUE enum decoded
# by a same-shape outer Deserialize body (extending RE-001-node115-chain-decoder-owners).
VARIANT_TABLE_ENUMS = [
    ({"accelerated", "constitutional", "ecosystem", "electoral"}, "GovCategory", "component:action-wire"),
    ({"borrow", "supply", "repay", "withdraw"}, "BoleOperation", "component:exchange"),
    ({"yes", "no", "abstain"}, "GovVoteOption", "component:action-wire"),
    ({"Local", "Sandbox", "Testnet", "Mainnet"}, "Chain", "component:constants"),
    ({"registerAsset", "setOracle", "insertMarginTable"}, "Hip3SubDeployerActionVariant", "component:dex-registry"),
    ({"day", "sday", "nesday", "rsday"}, "Time", "component:foundation"),
    ({"e", "a", "d"}, "Hip3CrossMarginTradingMode", "component:risk"),
    ({"d", "v", "l", "a"}, "SignatureTrackerName", "component:consensus"),
    ({"D", "E"}, "GossipPriorityGasAuctionChange", "component:transport"),
]


def extract_relro_tables(im, f):
    """Extract relocated {ptr, len} string arrays in .data.rel.ro referenced via LEA by f."""
    out = []
    for _, kind, to in f[5]:
        if kind != "lea" or not im.inside(".data.rel.ro", to, 16):
            continue
        arr = []
        p = to
        while len(arr) < 16 and im.inside(".data.rel.ro", p, 16):
            s = im.slice_at(p)
            if not s or len(s) > 45:
                break
            arr.append(s)
            p += 16
        if len(arr) >= 2:
            out.append((to, tuple(arr)))
    return out


def match_callee_variant_enum(im, x, a):
    """Walk 1-hop and 2-hop direct callees for a relocated variant-name table matching a known enum."""
    f = x.by[a]
    c1 = sorted({to for _, _, to in f[4] if to in x.by and to != a})
    c2 = sorted({to for c in c1 for _, _, to in x.by[c][4] if to in x.by and to != c and to != a} - set(c1))

    # Prefer 2-hop specific visit_str tables over 1-hop generic dispatchers when multiple match
    matches = []
    for hop, group in ((2, c2), (1, c1)):
        for c in group:
            for tbl_va, arr in extract_relro_tables(im, x.by[c]):
                # Only consider the leading contiguous strings of the table (first 6 entries)
                s_set = set(arr[:6])
                for req, enum_name, enum_owner in VARIANT_TABLE_ENUMS:
                    if req <= s_set:
                        # Avoid accidental 'D','E' or 'd','v','l','a' match when table starts with 'variant index'
                        if len(req) <= 3 and arr[0].startswith(("variant index", "field index")):
                            continue
                        matches.append((len(req), hop, enum_name, enum_owner, c, tbl_va, arr[:5]))
    if not matches:
        return None
    # Highest specificity (most required strings matched), then deeper visit_str hop
    matches.sort(key=lambda m: (-m[0], -m[1], m[4]))
    _, hop, enum_name, enum_owner, c, tbl_va, sample = matches[0]
    return enum_name, enum_owner, f"hop-{hop} callee {c:#x} relro table {tbl_va:#x} {list(sample)}"


def audit_window(im, x, rules, a, w, proposed_owner, subject_reason):
    comp = w["component"]
    mine = "component:" + comp
    lbl = w["label"]
    m = owners.SUBJECT.search(lbl)
    label_type = m[1] if m else ""
    texts = x.texts[a]

    # 1. Prose caller-file false positives in label_subject()
    if "the label cites a source file" in subject_reason:
        if "drop_in_place" in lbl:
            return ("retag-drop-glue", "sysroot:core", "prose-caller-file-and-drop",
                    "drop_in_place glue; label_subject() matched caller path in prose")
        return ("keep-component", mine, "prose-caller-file-false-positive",
                f"label_subject() matched caller file mentioned in prose; keep {comp}")

    # 2. Ambiguous struct name UserData (OpenOrderTracker value in orderbook vs risk UserData)
    if label_type == "UserData" and comp == "orderbook" and "open order tracker" in lbl.lower():
        return ("keep-component", mine, "ambiguous-struct-name",
                "OpenOrderTracker::UserData {e: Ntl, a: SeqMap<Perp, PerpData>} is distinct from risk::UserData; keep orderbook")

    # 3. 1-hop / 2-hop callee variant-table check on Deserialize bodies (catches mislabeled shape-matches!)
    if "Deserialize" in lbl:
        hit = match_callee_variant_enum(im, x, a)
        if hit:
            true_type, true_owner, ev = hit
            if true_type != label_type:
                verdict = "keep-fix-label" if true_owner == mine else "move-fix-label"
                return (verdict, true_owner, "mislabel-callee-variant-table",
                        f"MISLABEL: labelled {label_type} but binary decodes {true_type} ({ev})")
            # Label matches binary variant table
            if true_type == "GossipPriorityGasAuctionChange":
                return ("keep-review-pending", mine, "confirmed-unsettled-review",
                        f"binary confirms {true_type} ({ev}); owner rests on reviews only (kept per RE-001)")
            return ("confirmed-type-owner", true_owner, "callee-variant-table-confirmed",
                    f"binary confirms {true_type} ({ev}); domain owner {true_owner} vs registered {comp}")

    # 4. Direct .rodata field/variant literal match on Serialize/Deserialize bodies
    if label_type in TYPE_FIELD_SIGNATURES:
        req_keys, type_owner = TYPE_FIELD_SIGNATURES[label_type]
        if req_keys <= texts:
            keys_s = ",".join(sorted(req_keys))
            if label_type == "EvmContract":
                return ("keep-review-pending", mine, "field-literals-confirmed-review",
                        f"loads EvmContract keys [{keys_s}]; SpotMeta field (assets) vs evm expecting -- review with Slice 1")
            return ("confirmed-type-owner", type_owner, "rodata-field-literals",
                    f"body loads {label_type} field/variant literals [{keys_s}]; domain owner {type_owner} vs registered {comp}")

    # 5. Derived Ord/PartialOrd/Eq helpers (no .rodata field names emitted by derive)
    if "derived " in lbl and ("::cmp" in lbl or "::partial_cmp" in lbl or "::eq" in lbl):
        return ("keep-no-binary-type-proof", mine, "derived-ord-eq-no-literals",
                f"derived comparison helper for {label_type}; no own .rodata/Location type proof (called from action-wire vote/outcome ordering)")

    # 6. Check if direct .data.rel.ro name table exists
    own_tbls = extract_relro_tables(im, x.by[a])
    if own_tbls:
        tbl_va, arr = own_tbls[0]
        return ("keep-review-pending", mine, "own-name-table-review",
                f"references .data.rel.ro table {tbl_va:#x} {list(arr[:5])}; requires type-owner settlement")

    # 7. No binary type string, field key, or callee variant table in body
    return ("keep-no-binary-type-proof", mine, "no-binary-type-evidence",
            f"no own derive string, field literal, or callee variant table names {label_type}; label alone does not prove move")


def tsv(header, rows):
    return "\t".join(header) + "\n" + "".join("\t".join(map(str, r)) + "\n" for r in rows)


def compute(commit):
    im = decode.Image()
    funcs = decode.load()
    x = features.Features(im, funcs)
    registry = owners.Registry(commit)
    with (OWNERS_DIR / "type-owners.tsv").open() as fh:
        types = {r["type"]: r for r in csv.DictReader(fh, delimiter="\t")}
    rules = owners.Rules(x, registry, types)

    rows = []
    for a, w in sorted(rules.window.items()):
        tag, mine = w.get("dependency"), "component:" + w["component"]
        for name, rule in (("own-type", rules.own_type), ("own-location", rules.own_location), ("type-unsettled", rules.type_unsettled),
                           ("drop-slot", rules.drop_slot), ("label", lambda a: rules.label_subject(w["label"]))):
            r = rule(a)
            if not r:
                continue
            if tag or r[0] == mine:
                break
            if name == "label":
                verdict, target_owner, rule_name, ev = audit_window(im, x, rules, a, w, r[0], r[1])
                m = owners.SUBJECT.search(w["label"])
                ltype = m[1] if m else ""
                rows.append((
                    f"{a:#x}", f"{x.by[a][1]:#x}", x.size[a], w["id"], w["component"],
                    r[0], ltype, verdict, target_owner, rule_name, ev,
                ))
            break

    files = {
        "label-disagree-audit.tsv": tsv(
            ("start_va", "end_va", "size", "window_id", "registered_component", "label_proposed_owner",
             "label_type", "verdict", "recommended_owner", "audit_rule", "evidence"),
            rows,
        ),
    }
    summary = {
        "packet_id": "RE-001-i11362-label-disagree-audit-w2",
        "issue": "#11362",
        "slice": "Slice 2 (label and component disagree binary audit)",
        "target_sha256": TARGET_SHA,
        "registry_commit": commit,
        "total_windows": len(rows),
        "total_bytes": sum(r[2] for r in rows),
        "by_verdict": dict(sorted(collections.Counter(r[7] for r in rows).items())),
        "by_audit_rule": dict(sorted(collections.Counter(r[9] for r in rows).items())),
        "mislabeled_windows": [
            {"start_va": r[0], "window_id": r[3], "label_type": r[6], "verdict": r[7], "recommended_owner": r[8], "evidence": r[10]}
            for r in rows if r[9] == "mislabel-callee-variant-table"
        ],
    }
    files["summary.json"] = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    return files, summary


def validate(table_text, valid_components):
    rows = list(csv.DictReader(io.StringIO(table_text), delimiter="\t"))
    seen_va = set()
    seen_id = set()
    allowed_verdicts = {
        "keep-component", "keep-fix-label", "move-fix-label", "retag-drop-glue",
        "confirmed-type-owner", "keep-review-pending", "keep-no-binary-type-proof",
    }
    for r in rows:
        va = int(r["start_va"], 16)
        end = int(r["end_va"], 16)
        sz = int(r["size"])
        if end - va != sz or sz <= 0:
            raise ValueError(f"invalid extent at {va:#x}")
        if va in seen_va or r["window_id"] in seen_id:
            raise ValueError(f"duplicate window {va:#x} / {r['window_id']}")
        seen_va.add(va)
        seen_id.add(r["window_id"])
        if r["verdict"] not in allowed_verdicts:
            raise ValueError(f"invalid verdict {r['verdict']} at {va:#x}")
        own = r["recommended_owner"]
        if not own or not own.startswith(("component:", "crate:", "sysroot:", "native:")):
            raise ValueError(f"invalid owner {own} at {va:#x}")
        if own.startswith("component:") and own not in valid_components:
            raise ValueError(f"unknown component {own} at {va:#x}")
        if not r["evidence"].strip():
            raise ValueError(f"empty evidence at {va:#x}")


def self_test():
    valid_comps = {"component:" + c["id"] for c in json.loads((ROOT / "research/components.json").read_text())["components"]}
    text = (PACKET / "label-disagree-audit.tsv").read_text()
    validate(text, valid_comps)

    # 1. Duplicate VA rejected
    lines = text.splitlines(True)
    try:
        validate("".join(lines + [lines[1]]), valid_comps)
        raise SystemExit("FAIL: duplicate VA not rejected")
    except ValueError:
        pass

    # 2. Invalid verdict rejected
    try:
        validate(text.replace("keep-no-binary-type-proof", "bogus-verdict", 1), valid_comps)
        raise SystemExit("FAIL: invalid verdict not rejected")
    except ValueError:
        pass

    # 3. Unknown component rejected
    try:
        validate(text.replace("component:action-wire", "component:made-up", 1), valid_comps)
        raise SystemExit("FAIL: unknown component not rejected")
    except ValueError:
        pass

    # 4. Empty evidence rejected
    l4 = text.splitlines()
    cols = l4[1].split("\t")
    cols[10] = ""
    l4[1] = "\t".join(cols)
    try:
        validate("\n".join(l4) + "\n", valid_comps)
        raise SystemExit("FAIL: empty evidence not rejected")
    except ValueError:
        pass

    print("SELF_TEST_OK: 1 positive + 4/4 negative controls passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--commit")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return

    if args.check:
        commit = args.commit or json.loads((PACKET / "summary.json").read_text())["registry_commit"]
    else:
        commit = args.commit or subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()

    files, summary = compute(commit)
    valid_comps = {"component:" + c["id"] for c in json.loads((ROOT / "research/components.json").read_text())["components"]}
    validate(files["label-disagree-audit.tsv"], valid_comps)

    for name, text in files.items():
        if args.check:
            if (PACKET / name).read_text() != text:
                raise SystemExit(f"{name}: recomputed output differs")
        else:
            (PACKET / name).write_text(text)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
