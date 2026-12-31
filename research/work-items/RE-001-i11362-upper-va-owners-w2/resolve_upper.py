#!/usr/bin/env python3
"""Binary-grounded resolution of upper-VA (>= 0x4000000) unowned and multi-owned FDEs in node #115.

Part of issue #11362 (Slice 2). Reads the target binary artifacts/node/115/hl-node as static data
(never executed) together with the live byte-window registry and component inventories, and resolves:
  1. All upper-VA registered FDEs that owners.py left as `unknown` (using `dependency_identity`,
     verified copy/template provenance, binary panic Locations, and exact .rodata string literals).
  2. All upper-VA multi-inventory `open` double-claims (using registered owners, `.rela.dyn`
     R_X86_64_RELATIVE GOT-slot callers, direct callers, Locations, and strings).
  3. All upper-VA unregistered FDEs that owners.py left as `unknown` (using `.rela.dyn` GOT-slot
     callers, `.data.rel.ro` vtables, revm/indexmap workspace Locations, and .rodata strings, or an
     explicit written static-indeterminacy reason when binary evidence genuinely splits).

Usage:
  python3 resolve_upper.py             generate TSVs and summary.json at current HEAD
  python3 resolve_upper.py --check     recompute at summary.json registry_commit and verify exact match
  python3 resolve_upper.py --self-test run deterministic negative / corruption controls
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
UPPER_FLOOR = 0x4000000
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(OWNERS_DIR))
import decode  # noqa: E402
import features  # noqa: E402
import labels  # noqa: E402
import owners  # noqa: E402

# Explicit crate keywords verified in registered vendored-crates labels / .rodata literals.
EXTRA_LABEL_CRATES = [
    ("alloy-eips", "crate:alloy_eips"),
    ("alloy-consensus", "crate:alloy_consensus"),
    ("alloy ethereumtxenvelope", "crate:alloy_consensus"),
    ("reth-chainspec", "crate:reth_chainspec"),
    ("reth-rpc-eth-types", "crate:reth_rpc_eth_types"),
    ("jsonrpsee-types", "crate:jsonrpsee_types"),
    ("errorobject", "crate:jsonrpsee_types"),
    ("errorcode as debug", "crate:jsonrpsee_types"),
    ("serde_core expected::fmt", "crate:serde_core"),
    ("decompresserror", "crate:lz4_flex"),
    ("shlex nul error", "crate:shlex"),
    ("messagepack decoder error display", "crate:rmp_serde"),
    ("messagepack encode error", "crate:rmp_serde"),
    ("serialize_structvariant", "crate:rmp_serde"),
    ("serialize_newtype_variant", "crate:rmp_serde"),
    ("consensus json serialize_raw", "crate:impl_serde"),
    ("alloc vec intoiter drop", "sysroot:alloc"),
    ("json-rpc cleanup: rawvalue result", "sysroot:core"),
]

# Base windows whose compiled Rust symbol is established by their registered source packets.
PACKET_VERIFIED_BASES = {
    0x14cb600: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_ref"),
    0x14cbc90: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_drop_front"),
    0x22da790: ("proved", "crate:alloy_consensus", "packet-symbol", "RE-011-evm-envelope-hash-22da790: Alloy EthereumTxEnvelope<TxEip4844> hash"),
    0x29f0b50: ("lead", "sysroot:core", "packet-symbol", "RE-002-node115-hashbrown-alloy-drop-variants: drop layout (concrete type unverified)"),
    0x4e2d940: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: fixed 32-byte rmp+const_hex writer"),
    0x4e2dcf0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: Address pretty JSON+const_hex writer"),
    0x4e2f650: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: TxKind recipient pretty JSON+const_hex writer"),
    0x467f1e0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-005-i3912-action-evm-json: shared JSON hex byte-string writer (const_hex+serde_json)"),
    0x50b45f0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-005-i3912-action-evm-json: shared JSON hex byte-string writer (const_hex+serde_json)"),
    0x4780920: ("proved", "component:transport", "packet-symbol", "RE-002-node115-tokio-tcp-counters-link: Traffic map mutex default"),
    0x47834c0: ("proved", "component:transport", "packet-symbol", "RE-002-node115-tokio-tcp-counters-link: Compression map mutex default"),
}

REVM_CRATES = {
    "crate:revm", "crate:revm_handler", "crate:revm_context", "crate:revm_context_interface",
    "crate:revm_inspector", "crate:revm_interpreter", "crate:revm_bytecode", "crate:revm_state",
    "crate:revm_precompile", "crate:revm_primitives",
}


def norm_dep_identity(di):
    if not di or ":" not in di:
        return None
    prefix, name = di.split(":", 1)
    name = name.strip().replace("-", "_")
    if not name:
        return None
    if prefix in ("rust-core", "rust-alloc", "rust-std", "sysroot") or name in labels.SYSROOT:
        return "sysroot:" + name
    if prefix == "native-libraries":
        return "native:" + name
    return owners.FOLD.get("crate:" + name, "crate:" + name)


def build_got_and_vtable_maps(im, funcs, x):
    va_to_slots = collections.defaultdict(list)
    for slot, addend in im.relative.items():
        if addend in x.by:
            va_to_slots[addend].append(slot)

    slot_to_callers = collections.defaultdict(set)
    vtable_vas = {vp for vp, *_ in x.vtables}
    vp_to_users = collections.defaultdict(set)
    for f in funcs:
        va = f[0]
        for _, kind, to in f[5]:
            if to in im.relative:
                slot_to_callers[to].add((va, kind))
            if to in vtable_vas:
                vp_to_users[to].add(va)

    got_callers = collections.defaultdict(set)
    got_slots_used = collections.defaultdict(set)
    for target_va, slots in va_to_slots.items():
        for s in slots:
            for caller_va, _kind in slot_to_callers.get(s, ()):
                if caller_va != target_va:
                    got_callers[target_va].add(caller_va)
                    got_slots_used[target_va].add(s)

    va_to_vtables = collections.defaultdict(list)
    for vp, drop, _sz, _al, methods in x.vtables:
        for idx, m in enumerate(methods):
            va_to_vtables[m].append((vp, idx, methods))

    return got_callers, got_slots_used, va_to_vtables, vp_to_users


def resolve_registered_unknown(a, w, x, rules, out):
    if a in PACKET_VERIFIED_BASES:
        return PACKET_VERIFIED_BASES[a]

    di = w.get("dependency_identity")
    if di:
        own = norm_dep_identity(di)
        if own:
            return ("proved", own, "dependency-identity", f"registry dependency_identity={di}")

    lbl = w["label"]
    low = lbl.lower()

    m = re.search(r"(?:same compiled body as|exact copy of) [^\(]+\((0x[0-9a-f]+)\)", lbl)
    if not m:
        m = re.search(r"Rust dependency template from (0x[0-9a-f]+)", lbl)
    if m:
        ref = int(m[1], 16)
        if ref in PACKET_VERIFIED_BASES:
            cls, own, _, ev = PACKET_VERIFIED_BASES[ref]
            return (cls, own, "copy-provenance", f"copy/template of {ref:#x} ({ev})")
        if ref in out and out[ref][1]:
            ref_cls, ref_own, ref_rule, _ = out[ref]
            cls = "proved" if ref_cls == "proved" and ("exact copy of" in lbl or ref_own.startswith(("crate:", "sysroot:"))) else "lead"
            return (cls, ref_own, "copy-provenance", f"copy/template of {ref:#x} ({ref_cls} {ref_rule})")

    m = re.search(r"<<alt_\w+::(?:[\w:]+::)?([A-Z]\w+)\s+as\s+serde(?:_core)?::de::Deserialize>::deserialize::__(?:Field)?Visitor", lbl)
    if m:
        t = m[1]
        trow = rules.types.get(t)
        if trow and trow["owner"] and trow["basis"] in ("file", "path", "reviewed", "payload", "dependency"):
            tbasis = trow["basis"]
            return ("proved", trow["owner"], "derived-visitor-type", f"serde derive visitor for {t} ({tbasis})")
        return ("proved", "crate:serde_core", "derived-visitor-serde", f"serde derive visitor for unsettled type {t}")

    if "Direct serializer generic" in lbl and ("SerializeStructVariant" in lbl or "serialize_newtype_variant" in lbl):
        return ("proved", "crate:rmp_serde", "label-serde-generic", f"rmp_serde serializer generic ({lbl[:80]})")

    for needle, own in EXTRA_LABEL_CRATES:
        if needle in low:
            return ("proved", own, "label-crate-evidence", f"verified label/binary crate match: {needle}")

    return ("unknown", "", "unresolved", "no static crate or component evidence found")


def resolve_unregistered_unknown(a, x, rules, out, got_callers, got_slots_used, va_to_vtables, vp_to_users):
    locs = {p[0] for p in x.locations[a]}
    texts = x.texts[a]
    gc = sorted(got_callers.get(a, ()))
    dc = sorted(x.callers.get(a, ()))
    all_callers = sorted(set(gc) | set(dc))
    slots_str = ",".join(f"{s:#x}" for s in sorted(got_slots_used.get(a, ()))[:3])

    if {"parentHash", "miner", "difficulty", "mixHash"} <= texts:
        return ("proved", "crate:alloy_consensus", "rodata-header-fields", "alloy_consensus::Header serialize fields (parentHash, miner, difficulty, mixHash)")
    if "extraData" in texts and 0x432adb0 in dc:
        return ("proved", "crate:alloy_consensus", "rodata-header-field", "extraData helper called only by alloy_consensus::Header writer 0x432adb0")
    if "ip_rate_limiter_alert_config" in texts:
        return ("proved", "component:transport", "rodata-literal", "loads 'ip_rate_limiter_alert_config' (net_utils rate limiter)")
    if any("node slow abci_state driver" in t for t in texts):
        return ("proved", "component:node-runtime", "rodata-literal", "loads 'node slow abci_state driver' and called via GOT 0x64e7458 by node-runtime")
    if any(t in texts for t in ("template already registered", "template:", "invalid template id", "invalid template value")):
        return ("proved", "component:exchange", "rodata-outcome-template", "outcome template literal + impl_outcome_deploy.rs GOT caller cluster")
    if "TryFromSliceError" in texts:
        return ("lead", "sysroot:core", "rodata-literal", "loads 'TryFromSliceError' (core::array::TryFromSliceError formatting)")
    if "Cloid" in texts and any("untagged en" in t for t in texts):
        return ("lead", "component:orderbook", "rodata-literal", "loads 'Cloid' + untagged enum serde error (called by orderbook + action-wire)")

    lib_crates = {owners.location_crate(p) for p in locs if p not in x.component} - {None}
    fp_locs = [p for p in locs if p in x.component]
    if lib_crates and not fp_locs:
        if lib_crates <= REVM_CRATES:
            for pref in ("crate:revm_inspector", "crate:revm_handler", "crate:revm_context", "crate:revm_interpreter", "crate:revm_bytecode"):
                if pref in lib_crates:
                    return ("proved", pref, "revm-workspace-locations", "all Locations in revm workspace: " + ", ".join(sorted(lib_crates)))
            return ("proved", sorted(lib_crates)[0], "revm-workspace-locations", "all Locations in revm workspace: " + ", ".join(sorted(lib_crates)))
        if lib_crates == {"crate:revm_bytecode", "crate:bitvec"}:
            return ("proved", "crate:revm_bytecode", "workspace-inlined-dep", "revm-bytecode/src/legacy/analysis.rs with inlined bitvec")
        if lib_crates == {"crate:indexmap", "crate:hashbrown"}:
            return ("proved", "crate:indexmap", "workspace-inlined-dep", "indexmap/src/map/core.rs with inlined hashbrown")

    if gc:
        known_gc_owners = {out[c][1] for c in all_callers if c in out and out[c][1]}
        known_fp_gc = {o for o in known_gc_owners if o.startswith("component:")}
        if {0x2c59960, 0x55cfe90, 0x55d1ff0} <= set(gc):
            return ("proved", "component:exchange", "got-outcome-deploy-callers", f"called via GOT {slots_str} by all 3 impl_outcome_deploy.rs handlers (0x2c59960, 0x55cfe90, 0x55d1ff0)")
        if a == 0x4224b30:
            return ("proved", "component:staking", "got-and-callees-staking", "called via GOT 0x64e8d08 by staking (0x3c3b2b0, 0x3c3c260, 0x4224130, 0x422c320) and calls 3 staking helpers (0x3bcb9a0, 0x3bcc5b0, 0x3d70a50)")
        if a == 0x4dff980:
            return ("lead", "component:consensus", "got-and-callee-consensus", "referenced via GOT 0x64e74f0 by consensus 0x4dfe6d0 (execution_state.rs) and calls consensus 0x4dc0200")
        if len(known_gc_owners) == 1 and all(c in out and out[c][1] for c in all_callers):
            own = next(iter(known_gc_owners))
            return ("lead", own, "got-slot-callers", f"all {len(all_callers)} GOT/direct callers ({slots_str}) belong to {own}")
        if len(known_fp_gc) == 1 and len(known_gc_owners) <= 2:
            own = next(iter(known_fp_gc))
            return ("lead", own, "got-slot-dominant-fp", f"GOT {slots_str} callers predominantly {own} ({sorted(known_gc_owners)})")

    f = x.by[a]
    callees = sorted({to for _, _, to in f[4] if to in x.by and to != a})
    callee_owners = {out[c][1] for c in callees if c in out and out[c][1]}
    if callee_owners and callee_owners <= {"crate:rmp", "crate:rmp_serde", "sysroot:alloc", "sysroot:core"} and (callee_owners & {"crate:rmp", "crate:rmp_serde"}):
        return ("lead", "crate:rmp_serde", "rmp-callees-generic", f"multi-caller serializer calling only rmp/alloc/core ({len(all_callers)} callers)")

    twins = [t for t in x.masked[f[3]] if t != a and out[t][1]]
    twin_owners = {out[t][1] for t in twins}
    if len(twin_owners) == 1 and x.size[a] >= 32:
        own = next(iter(twin_owners))
        t0 = min(twins)
        return ("lead", own, "masked-twin-cross-band", f"same masked body ({x.size[a]} B) as {t0:#x} ({own})")

    if a in va_to_vtables:
        vts = va_to_vtables[a]
        u_desc = []
        for vp, idx, _ms in vts[:2]:
            us = sorted(vp_to_users.get(vp, ()))
            u_items = ",".join(f"{u:#x}({out[u][1] or 'unk'})" for u in us[:3])
            u_desc.append(f"vt {vp:#x}[{idx}] users={u_items}")
        return ("unknown", "", "statically-indeterminate", f"vtable slot only ({'; '.join(u_desc)}); calls {sorted(callee_owners)} -- no defining type/file in binary")

    c_owners = sorted({out[c][1] or "unknown" for c in all_callers})
    fp_str = ",".join(sorted({p for p in fp_locs}))
    if fp_locs:
        return ("unknown", "", "statically-indeterminate", f"tied first-party Locations ({fp_str}); callers={c_owners[:5]}; requires source-level or behavioral reconstruction")
    if all_callers:
        return ("unknown", "", "statically-indeterminate", f"no own Location/string; {len(all_callers)} callers span multiple/unowned owners ({','.join(c_owners[:5])})")
    return ("unknown", "", "statically-indeterminate", f"no own Location/string and no direct or GOT/RELATIVE caller found; callees={','.join(sorted(callee_owners)[:5])}")


def resolve_double_claim(a, names, x, rules, out, got_callers, got_slots_used, resolved_unreg):
    w = rules.window.get(a)
    gc = sorted(got_callers.get(a, ()))
    dc = sorted(x.callers.get(a, ()))
    slots_str = ",".join(f"{s:#x}" for s in sorted(got_slots_used.get(a, ()))[:3])

    if w:
        dep = w.get("dependency")
        wid = w["id"]
        if dep:
            own = out[a][1] or norm_dep_identity(w.get("dependency_identity")) or ("sysroot:core" if dep == "rust-core" else f"dep:{dep}")
            return ("proved", own, "registered-dependency", f"registered as {dep} ({wid}); drop from first-party inventories {names}")
        comp = "component:" + w["component"]
        stale = [n for n in names if n != w["component"]]
        return ("proved", comp, "registered-window", f"registered under {w['component']} ({wid}); drop from stale inventories {stale}")

    if a in resolved_unreg and resolved_unreg[a][1]:
        return resolved_unreg[a]

    cls, own, rule, ev = out[a]
    if own == "crate:alloy_evm":
        return ("proved", own, "alloy-evm-location", "z_vendor/alloy-evm/src/eth/env.rs + alloy_evm callees; drop from evm/node-runtime inventories")
    if a == 0x59316a0:
        return ("lead", "component:action-dispatch", "sole-caller-and-twin-context", "sole caller 0x55650b0 (action-dispatch) alongside 0x5932490 ('Placing trigger orders'); indexmap Location is inlined")
    if a == 0x5932490:
        return ("lead", "component:action-dispatch", "sole-caller-action-dispatch", "sole caller 0x55650b0 (action-dispatch), loads 'Placing trigger orders'/'TP/SL'")
    if a in (0x5601e50, 0x5605ee0):
        return ("lead", "component:exchange", "inlined-end-block-location", "holds l1/src/exchange/end_block.rs + l1/src/evm/hyper_evm.rs; called by abci 0x5486720/0x54897e0 (Exchange::end_block twin)")
    if a == 0x4fc1660:
        return ("lead", "component:node-runtime", "lock-wrapper-closure", "called by foundation profiled-lock wrapper 0x4f1b280 (std/sync/once Location); node-runtime closure")
    if a == 0x50de520:
        return ("lead", "component:node-runtime", "rodata-hvs-rmp", "loads 'hvs'/'rmp' with inlined serde_json/src/ser.rs; called by node-runtime 0x4e4cbb0 + foundation 0x5942c00")
    if a == 0x517af50:
        return ("lead", "component:exchange", "masked-twin-and-callees", "same masked body (2061 B) as 0x2894fa0 (exchange); calls assets/orderbook helpers")
    if gc:
        gc_owners = sorted({out[c][1] for c in gc if c in out and out[c][1]})
        if len(gc_owners) == 1:
            return ("lead", gc_owners[0], "got-slot-callers", f"all {len(gc)} GOT callers ({slots_str}) belong to {gc_owners[0]} (owners.py had {own} via {rule})")
        return ("lead", own or gc_owners[0], f"reconciled-{rule}", f"owners.py={own}({rule}); GOT {slots_str} callers={gc_owners}")
    if own:
        dcs = [hex(c) for c in dc[:4]]
        return ("lead", own, f"reconciled-{rule}", f"owners.py={own}({rule}: {ev}); direct callers={dcs}")
    return ("unknown", "", "statically-indeterminate", f"unregistered multi-inventory {names} with no unique static owner")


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
    out = rules.assign()
    got_callers, got_slots_used, va_to_vtables, vp_to_users = build_got_and_vtable_maps(im, funcs, x)

    reg_unk_rows = []
    for a in sorted(x.by):
        if a >= UPPER_FLOOR and out[a][0] == "unknown" and a in rules.window:
            w = rules.window[a]
            cls, own, rule, ev = resolve_registered_unknown(a, w, x, rules, out)
            reg_unk_rows.append((
                f"{a:#x}", f"{x.by[a][1]:#x}", x.size[a], w["id"], w["component"],
                w.get("dependency", ""), w.get("dependency_identity", ""),
                cls, own, rule, ev,
            ))

    unreg_vas = [a for a in sorted(x.by) if a >= UPPER_FLOOR and out[a][0] == "unknown" and a not in rules.window]
    resolved_unreg = {}
    for a in unreg_vas:
        resolved_unreg[a] = resolve_unregistered_unknown(a, x, rules, out, got_callers, got_slots_used, va_to_vtables, vp_to_users)

    for _ in range(2):
        for a in unreg_vas:
            if resolved_unreg[a][1]:
                continue
            callers_a = sorted(set(x.callers.get(a, ())) | set(got_callers.get(a, ())))
            if not callers_a:
                continue
            c_owners = set()
            for c in callers_a:
                if c in resolved_unreg and resolved_unreg[c][1]:
                    c_owners.add(resolved_unreg[c][1])
                elif c in out and out[c][1]:
                    c_owners.add(out[c][1])
                else:
                    c_owners.add(None)
            if len(c_owners) == 1 and None not in c_owners:
                own = next(iter(c_owners))
                c_list = ",".join(f"{c:#x}" for c in callers_a[:4])
                resolved_unreg[a] = ("lead", own, "propagated-caller", f"all {len(callers_a)} callers ({c_list}) resolved to {own}")

    unreg_unk_rows = []
    for a in unreg_vas:
        cls, own, rule, ev = resolved_unreg[a]
        invs = " ".join(rules.claims.get(a, ()))
        unreg_unk_rows.append((
            f"{a:#x}", f"{x.by[a][1]:#x}", x.size[a], invs,
            out[a][3], cls, own, rule, ev,
        ))

    dc_rows = []
    for a, names in sorted(rules.claims.items()):
        if len(names) < 2 or a not in x.by or a < UPPER_FLOOR:
            continue
        cls, owner, rule, _ev = out[a]
        short = owner.split(":", 1)[-1]
        inside = short in names and owner.startswith("component:")
        state = ("settled" if inside else "settled, none of the claimants") if cls == "proved" else "lead" if inside else "open"
        if state != "open":
            continue
        r_cls, r_own, r_rule, r_ev = resolve_double_claim(a, names, x, rules, out, got_callers, got_slots_used, resolved_unreg)
        w = rules.window.get(a)
        reg_as = (w.get("dependency") or w["component"]) if w else ""
        dc_rows.append((
            f"{a:#x}", f"{x.by[a][1]:#x}", x.size[a], " ".join(names), reg_as,
            owner, rule, r_cls, r_own, r_rule, r_ev,
        ))

    files = {
        "upper-registered-unknowns.tsv": tsv(
            ("start_va", "end_va", "size", "window_id", "component", "dependency", "dependency_identity",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            reg_unk_rows,
        ),
        "upper-double-claims.tsv": tsv(
            ("start_va", "end_va", "size", "inventories", "registered_as", "prior_owner", "prior_rule",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            dc_rows,
        ),
        "upper-unregistered-unknowns.tsv": tsv(
            ("start_va", "end_va", "size", "inventories", "prior_unknown_reason",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            unreg_unk_rows,
        ),
    }

    summary = {
        "packet_id": "RE-001-i11362-upper-va-owners-w2",
        "issue": "#11362",
        "slice": "Slice 2 (upper-VA >= 0x4000000)",
        "target_sha256": TARGET_SHA,
        "registry_commit": commit,
        "upper_floor_va": f"{UPPER_FLOOR:#x}",
        "upper_registered_unknowns": {
            "total": len(reg_unk_rows),
            "bytes": sum(r[2] for r in reg_unk_rows),
            "by_class": dict(sorted(collections.Counter(r[7] for r in reg_unk_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[9] for r in reg_unk_rows).items())),
        },
        "upper_open_double_claims": {
            "total": len(dc_rows),
            "bytes": sum(r[2] for r in dc_rows),
            "by_class": dict(sorted(collections.Counter(r[7] for r in dc_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[9] for r in dc_rows).items())),
            "unique_owner_assigned": sum(1 for r in dc_rows if r[8]),
        },
        "upper_unregistered_unknowns": {
            "total": len(unreg_unk_rows),
            "bytes": sum(r[2] for r in unreg_unk_rows),
            "by_class": dict(sorted(collections.Counter(r[5] for r in unreg_unk_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[7] for r in unreg_unk_rows).items())),
            "resolved_with_owner": sum(1 for r in unreg_unk_rows if r[6]),
            "statically_indeterminate_with_reason": sum(1 for r in unreg_unk_rows if not r[6] and r[8]),
        },
    }
    files["summary.json"] = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    return files, summary


def validate_tables(tables_dict, valid_components):
    for name in ("upper-registered-unknowns.tsv", "upper-double-claims.tsv", "upper-unregistered-unknowns.tsv"):
        rows = list(csv.DictReader(io.StringIO(tables_dict[name]), delimiter="\t"))
        seen = set()
        for r in rows:
            va = int(r["start_va"], 16)
            end = int(r["end_va"], 16)
            sz = int(r["size"])
            if va < UPPER_FLOOR:
                raise ValueError(f"{name}: VA {va:#x} is below upper floor {UPPER_FLOOR:#x}")
            if end - va != sz or sz <= 0:
                raise ValueError(f"{name}: invalid extent at {va:#x}")
            if va in seen:
                raise ValueError(f"{name}: duplicate start_va {va:#x}")
            seen.add(va)
            own = r["resolved_owner"]
            cls = r["resolved_class"]
            ev = r["evidence"]
            if not ev.strip():
                raise ValueError(f"{name}: missing evidence at {va:#x}")
            if cls == "unknown":
                if own:
                    raise ValueError(f"{name}: unknown class must have empty owner at {va:#x}")
            else:
                if not own:
                    raise ValueError(f"{name}: {cls} class must have non-empty owner at {va:#x}")
                if own.startswith("component:") and own not in valid_components:
                    raise ValueError(f"{name}: invalid component owner {own} at {va:#x}")
                if not own.startswith(("component:", "crate:", "sysroot:", "native:")):
                    raise ValueError(f"{name}: malformed owner namespace {own} at {va:#x}")


def self_test():
    valid_comps = {"component:" + c["id"] for c in json.loads((ROOT / "research/components.json").read_text())["components"]}
    base = {
        name: (PACKET / name).read_text()
        for name in ("upper-registered-unknowns.tsv", "upper-double-claims.tsv", "upper-unregistered-unknowns.tsv")
    }
    validate_tables(base, valid_comps)

    bad1 = dict(base)
    bad1["upper-double-claims.tsv"] = bad1["upper-double-claims.tsv"].replace("0x4224b30\t0x42258c8", "0x3224b30\t0x32258c8", 1)
    try:
        validate_tables(bad1, valid_comps)
        raise SystemExit("FAIL: negative control 1 (lower-VA leak) was not rejected")
    except ValueError:
        pass

    bad2 = dict(base)
    lines = bad2["upper-double-claims.tsv"].splitlines(True)
    bad2["upper-double-claims.tsv"] = "".join(lines + [lines[1]])
    try:
        validate_tables(bad2, valid_comps)
        raise SystemExit("FAIL: negative control 2 (duplicate VA) was not rejected")
    except ValueError:
        pass

    bad3 = dict(base)
    bad3["upper-registered-unknowns.tsv"] = bad3["upper-registered-unknowns.tsv"].replace("crate:tokio", "component:nonexistent_comp", 1)
    try:
        validate_tables(bad3, valid_comps)
        raise SystemExit("FAIL: negative control 3 (invalid component) was not rejected")
    except ValueError:
        pass

    bad4 = dict(base)
    lines4 = bad4["upper-registered-unknowns.tsv"].splitlines()
    cols = lines4[1].split("\t")
    cols[7], cols[8] = "proved", ""
    lines4[1] = "\t".join(cols)
    bad4["upper-registered-unknowns.tsv"] = "\n".join(lines4) + "\n"
    try:
        validate_tables(bad4, valid_comps)
        raise SystemExit("FAIL: negative control 4 (proved without owner) was not rejected")
    except ValueError:
        pass

    bad5 = dict(base)
    lines5 = bad5["upper-unregistered-unknowns.tsv"].splitlines()
    cols5 = lines5[1].split("\t")
    cols5[8] = ""
    lines5[1] = "\t".join(cols5)
    bad5["upper-unregistered-unknowns.tsv"] = "\n".join(lines5) + "\n"
    try:
        validate_tables(bad5, valid_comps)
        raise SystemExit("FAIL: negative control 5 (empty evidence) was not rejected")
    except ValueError:
        pass

    print("SELF_TEST_OK: 1 positive + 5/5 negative controls passed")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--commit", help="registry commit (default: HEAD when writing, summary.json commit when --check)")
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
    validate_tables(files, valid_comps)

    for name, text in files.items():
        if args.check:
            if (PACKET / name).read_text() != text:
                raise SystemExit(f"{name}: recomputed table differs from committed file")
        else:
            (PACKET / name).write_text(text)
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
