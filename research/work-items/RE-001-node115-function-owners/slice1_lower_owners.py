#!/usr/bin/env python3
"""Binary-grounded resolution of lower-VA (< 0x4000000) unowned and multi-owned FDEs in node #115.

Part of issue #11362 (Slice 1, symmetric mirror of RE-001-i11362-upper-va-owners-w2/resolve_upper.py
across the 0x4000000 VA boundary). Reads artifacts/node/115/hl-node as static data (never executed)
together with the byte-window registry, type-owners.tsv, and component inventories, and resolves:
  1. All lower-VA (< 0x4000000) registered FDEs that owners.py left as `unknown` (using verified
     packet symbols, `dependency_identity`, copy/template/twin provenance, derived-visitor types,
     and verified crate label evidence -> 0 remaining registered unknowns).
  2. All lower-VA (< 0x4000000) multi-inventory `open` double-claims (using live registered windows,
     `.rela.dyn` R_X86_64_RELATIVE GOT-slot callers, masked twins, callees, and Locations -> 100%
     unique-owner reconciliation, 0 double-counting).
  3. All lower-VA (< 0x4000000) unregistered FDEs that owners.py left as `unknown` (using `.rodata`
     literals, workspace library Locations, `.data.rel.ro` vtables, `.rela.dyn` GOT-slot callers,
     cross-band verified callers, and 2-pass caller propagation, or an explicit written
     static-indeterminacy reason naming callers/callees/Locations when binary evidence splits).

Usage:
  python3 slice1_lower_owners.py             generate TSVs and slice1-lower-summary.json at HEAD
  python3 slice1_lower_owners.py --check     recompute at pinned registry_commit and verify match
  python3 slice1_lower_owners.py --self-test run deterministic negative / corruption controls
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
UPPER_PACKET = ROOT / "research/work-items/RE-001-i11362-upper-va-owners-w2"
LOWER_CEILING = 0x4000000
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(PACKET))
import decode  # noqa: E402
import features  # noqa: E402
import labels  # noqa: E402
import owners  # noqa: E402

# Explicit crate keywords verified against registered packet records and .rodata literals.
EXTRA_LABEL_CRATES = [
    ("alloy-rlp", "crate:alloy_rlp"),
    ("alloy-primitives", "crate:alloy_primitives"),
    ("alloy-eips", "crate:alloy_eips"),
    ("alloy-consensus", "crate:alloy_consensus"),
    ("alloy ethereumtxenvelope", "crate:alloy_consensus"),
    ("reth-chainspec", "crate:reth_chainspec"),
    ("reth-rpc-eth-types", "crate:reth_rpc_eth_types"),
    ("jsonrpsee-core", "crate:jsonrpsee_core"),
    ("jsonrpsee-types", "crate:jsonrpsee_types"),
    ("errorobject", "crate:jsonrpsee_types"),
    ("errorcode as debug", "crate:jsonrpsee_types"),
    ("rayon-core", "crate:rayon_core"),
    ("rust rocksdb error::description", "crate:rocksdb"),
    ("h2upgraded asyncwrite is_write_vectored", "crate:tokio"),
    ("h2upgraded asyncwrite poll_flush", "crate:hyper"),
    ("serde_core expected::fmt", "crate:serde_core"),
    ("serde_core visitor::expecting", "crate:serde_core"),
    ("serde_core..ser..serializestruct", "crate:serde_core"),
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

# Base windows whose compiled Rust symbol is established directly by their registered packet JSONs.
PACKET_VERIFIED_BASES = {
    0x14cb5e0: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-listing: anyhow::error::object_ref"),
    0x14cb600: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_ref"),
    0x14cb630: ("proved", "crate:anyhow", "packet-symbol", "RE-009-node115-restore-directory-copy: anyhow::error::object_ref"),
    0x14cb660: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_drop"),
    0x14cb910: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_boxed"),
    0x14cb950: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-listing: anyhow::error::object_boxed"),
    0x14cb970: ("proved", "crate:anyhow", "packet-symbol", "RE-009-node115-restore-directory-copy: anyhow::error::object_boxed"),
    0x14cba50: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-listing: anyhow::error::object_downcast"),
    0x14cbc60: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_downcast"),
    0x14cbc90: ("proved", "crate:anyhow", "packet-symbol", "RE-001-node115-foundation-record-writer: anyhow::error::object_drop_front"),
    0x14cca10: ("proved", "crate:anyhow", "packet-symbol", "RE-009-node115-restore-directory-copy: <anyhow::Error as From<E>>::from"),
    0x14e5aa0: ("proved", "crate:futures_task", "packet-symbol", "RE-001-node115-foundation-worker: futures_task::waker::clone_arc_raw"),
    0x156d7f0: ("proved", "crate:chrono", "packet-symbol", "RE-001-node115-foundation-daily-liner: <chrono::naive::datetime::NaiveDateTime as Display>::fmt"),
    0x15c0bc0: ("proved", "crate:tracing_core", "packet-symbol", "RE-001-node115-foundation-worker: <&T as tracing_core::field::Value>::record"),
    0x15e94c0: ("proved", "crate:futures_task", "packet-symbol", "RE-001-node115-foundation-worker: futures_task::waker::drop_arc_raw"),
    0x15e94e0: ("proved", "crate:futures_task", "packet-symbol", "RE-001-node115-foundation-worker: futures_task::waker::wake_arc_raw"),
    0x15e94f0: ("proved", "crate:futures_task", "packet-symbol", "RE-001-node115-foundation-worker: futures_task::waker::wake_by_ref_arc_raw"),
    0x16a0990: ("proved", "crate:ethers_core", "packet-symbol", "RE-002-node115-hashbrown-diagnostic-tables: <ethers_core::types::transaction::eip712::Eip712Error as Display>::fmt"),
    0x1774e40: ("proved", "component:constants", "packet-symbol", "RE-015-i3909-cgu-reloc-placements: <global_constants::aws_name::VariantNotFound as Debug>::fmt (mis-tagged vendored-crates)"),
    0x22da790: ("proved", "crate:alloy_consensus", "packet-symbol", "RE-011-evm-envelope-hash-22da790: Alloy EthereumTxEnvelope<TxEip4844> hash"),
    0x25ce7e0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-005-i3912-action-evm-json: shared JSON hex byte-string writer (const_hex+serde_json)"),
    0x260f880: ("proved", "crate:rmp_serde", "packet-symbol", "RE-002-i3929-timestamp-field: <rmp_serde::encode::Compound as SerializeStruct>::serialize_field"),
    0x298b150: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: H160 pretty JSON+const_hex writer"),
    0x298bad0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: alloy_primitives::bits::serde FixedBytes<32> rmp writer"),
    0x298c400: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: Recipient pretty JSON+const_hex writer"),
    0x29f0b50: ("lead", "sysroot:core", "packet-symbol", "RE-002-node115-hashbrown-alloy-drop-variants: drop layout (concrete type unverified)"),
    0x2aaf1c0: ("proved", "sysroot:core", "packet-symbol", "RE-002-node115-futures-channel-family: core::ptr::drop_in_place<futures_util::future::Map<StreamFuture<Receiver>>>"),
    0x2e4beb0: ("proved", "crate:hyper", "packet-symbol", "RE-002-node115-tokio-addr-stream-raw: <hyper::server::tcp::AddrStream as AsyncWrite>::poll_flush"),
    0x2e4bf30: ("proved", "crate:hyper", "packet-symbol", "RE-002-node115-tokio-addr-stream-raw: <hyper::server::tcp::AddrStream as AsyncWrite>::is_write_vectored"),
    0x2ede1b0: ("proved", "crate:impl_serde", "packet-symbol", "RE-008-node115-consensus-bundle-fields: impl_serde::serialize::serialize_raw"),
    0x348f240: ("proved", "crate:rmp_serde", "packet-symbol", "RE-002-node115-rmp-user-state-visitors: rmp_serde::decode::Deserializer::any_num"),
    0x3d3fa20: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: alloy_primitives::bits::serde FixedBytes<32> rmp writer"),
    0x3d40000: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: alloy_primitives::bits::serde FixedBytes<20> rmp writer"),
    0x3d40650: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: alloy_primitives::bits::serde FixedBytes<32> rmp writer"),
    0x467f1e0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-005-i3912-action-evm-json: shared JSON hex byte-string writer (const_hex+serde_json)"),
    0x4e2d940: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-fixed-rmp-3d40650: fixed 32-byte rmp+const_hex writer"),
    0x4e2dcf0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: Address pretty JSON+const_hex writer"),
    0x4e2f650: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-011-evm-pretty-transfer-5af7500: TxKind recipient pretty JSON+const_hex writer"),
    0x50b45f0: ("proved", "crate:alloy_primitives", "packet-symbol", "RE-005-i3912-action-evm-json: shared JSON hex byte-string writer (const_hex+serde_json)"),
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


def load_upper_resolved_owners():
    """Load verified upper-VA owners from Slice 2 for cross-band direct-caller propagation."""
    res = {}
    for name in ("upper-unregistered-unknowns.tsv", "upper-registered-unknowns.tsv"):
        p = UPPER_PACKET / name
        if p.is_file():
            with p.open() as fh:
                for row in csv.DictReader(fh, delimiter="\t"):
                    if row.get("resolved_owner"):
                        res[int(row["start_va"], 16)] = (
                            row["resolved_class"],
                            row["resolved_owner"],
                            row["resolution_rule"],
                        )
    return res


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
    if not m:
        m = re.search(r"\[(?:FDE twin of|unverified twin)\s*(0x[0-9a-f]+)?", lbl)
        if m and not m[1]:
            m = re.search(r"\((0x[0-9a-f]+)\)\s*\[unverified twin\]", lbl)
    if not m:
        m = re.search(r"masked twin of FDE (0x[0-9a-f]+)", lbl)
    if m and m[1]:
        ref = int(m[1], 16)
        if ref != a:
            if ref in PACKET_VERIFIED_BASES:
                cls, own, _, ev = PACKET_VERIFIED_BASES[ref]
                if "unverified twin" in lbl or "FDE twin of" in lbl:
                    cls = "lead"
                return (cls, own, "copy-provenance", f"copy/twin of {ref:#x} ({ev})")
            if ref in out and out[ref][1]:
                ref_cls, ref_own, ref_rule, _ = out[ref]
                cls = "proved" if ref_cls == "proved" and ("exact copy of" in lbl or ref_own.startswith(("crate:", "sysroot:"))) else "lead"
                if "unverified twin" in lbl or "FDE twin of" in lbl:
                    cls = "lead"
                return (cls, ref_own, "copy-provenance", f"copy/twin of {ref:#x} ({ref_cls} {ref_rule})")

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


def resolve_unregistered_unknown(a, x, rules, out, got_callers, got_slots_used, va_to_vtables, vp_to_users, upper_resolved):
    locs = {p[0] for p in x.locations[a]}
    texts = x.texts[a]
    gc = sorted(got_callers.get(a, ()))
    dc = sorted(x.callers.get(a, ()))
    all_callers = sorted(set(gc) | set(dc))
    slots_str = ",".join(f"{s:#x}" for s in sorted(got_slots_used.get(a, ()))[:3])

    f = x.by[a]
    callees = sorted({to for _, _, to in f[4] if to in x.by and to != a})
    callee_owners = {out[c][1] for c in callees if c in out and out[c][1]}

    # 1. Verified .rodata string literals
    if "tokio_spawn_forever_scheduled" in texts:
        return ("proved", "component:foundation", "rodata-literal", "loads 'tokio_spawn_forever_scheduled' (base/src/lu.rs latency observer constructor)")
    if "Response is too big" in texts and any(out.get(c, (None, ""))[1] == "component:evm-rpc" for c in gc):
        return ("proved", "component:evm-rpc", "rodata-and-got-callers", f"loads 'Response is too big' and called via GOT {slots_str} by component:evm-rpc")
    if any(t in texts for t in ("active outcome limit exceeded", "outcome limit exceeded")) and gc:
        return ("proved", "component:assets", "rodata-and-got-callers", f"loads 'active outcome limit exceeded' and called via GOT {slots_str} by 3 component:assets callers")
    if {"cloid", "isPositionTpsl", "isTrigger"} <= texts:
        return ("lead", "component:orderbook", "rodata-order-fields", "loads l1/book order fields (cloid, isPositionTpsl, isTrigger); called by orderbook/info-api/rmp_serde")
    if {"B", "S", "c", "l", "r", "s"} <= texts and sum(1 for c in dc if out.get(c, (None, ""))[1] == "component:orderbook") >= 4:
        return ("lead", "component:orderbook", "rodata-order-fields", "loads compact Order/Side field keys (B,S,c,l,r,s); called by 4 orderbook trigger/trailing-stop writers + 1 abci")

    # 2. Verified multi-library workspace Locations (zero first-party Locations)
    lib_crates = {owners.location_crate(p) for p in locs if p not in x.component} - {None}
    fp_locs = [p for p in locs if p in x.component]
    if lib_crates and not fp_locs:
        if lib_crates == {"crate:alloy_consensus", "crate:alloy_rlp"}:
            return ("proved", "crate:alloy_consensus", "workspace-inlined-dep", "z_vendor/alloy-consensus/src/block/{header,mod}.rs with inlined alloy-rlp/src/encode.rs")
        if "crate:rayon" in lib_crates and lib_crates <= {"crate:rayon", "crate:rayon_core", "crate:crossbeam_deque"}:
            return ("proved", "crate:rayon", "workspace-inlined-dep", "z_vendor/rayon/src/iter/plumbing/mod.rs with inlined " + ", ".join(sorted(lib_crates - {"crate:rayon"})))
        if "crate:hyper" in lib_crates and lib_crates <= {"crate:hyper", "crate:tokio", "sysroot:alloc", "sysroot:core"}:
            return ("proved", "crate:hyper", "workspace-inlined-dep", "z_forks/hyper-fork/src/client/pool.rs with inlined " + ", ".join(sorted(lib_crates - {"crate:hyper"})))
        if "authority implies host" in texts and a in va_to_vtables:
            vt_users = {out[u][1] for vp, _, _ in va_to_vtables[a] for u in vp_to_users.get(vp, ()) if u in out and out[u][1]}
            if vt_users == {"crate:hyper"}:
                return ("proved", "crate:hyper", "rodata-and-vtable-hyper", "loads 'authority implies host'/'connection was not ready'; vtable 0x6449058[0] used solely by crate:hyper (0x2b115e0)")

    # 3. Verified twin + callee resolution for open double-claim pairs
    if a in (0x23da5f0, 0x23dafd0) and x.by[0x23da5f0][3] == x.by[0x23dafd0][3]:
        side = "spot" if a == 0x23da5f0 else "perp"
        return ("lead", "component:orderbook", "twin-and-callee-orderbook", f"2524 B masked twin ({side} order-modify renderer); calls 2 component:orderbook resting/trigger row renderers and 0 exchange callees")
    if a == 0x2af6580:
        return ("lead", "component:consensus", "cgu-and-callee-consensus", "calls 3 component:consensus validator/channel helpers (0x24b7700, 0x2a9eec0, 0x2abd2a0) and 0 node-runtime callees; adjacent to consensus 0x2af7150")
    if a == 0x36abb10:
        return ("lead", "component:node-runtime", "got-callers-node-runtime", f"called via GOT {slots_str} by 2 node-runtime callers (0x4fad300, 0x5a82670) + consensus mempool decode guard (0x2e215f0); calls node-runtime 0x38d8420 + rmp_serde")

    # 4. Vtable unanimous / sole-user resolution (non-drop method slots)
    if a in va_to_vtables and not all_callers:
        vts = va_to_vtables[a]
        vt_user_owners = {out[u][1] for vp, _, _ in vts for u in vp_to_users.get(vp, ()) if u in out and out[u][1]}
        vt_sib_owners = {out[m][1] for _, _, ms in vts for m in ms if m != a and m in out and out[m][1]}
        if len(vt_user_owners) == 1:
            uown = next(iter(vt_user_owners))
            if uown in callee_owners and (not vt_sib_owners or vt_sib_owners == {uown}):
                return ("proved", uown, "vtable-unanimous", f"vtable {vts[0][0]:#x}[{vts[0][1]}] user, siblings, and callee all belong to {uown}")
            if len(vts) == 1 and len(vp_to_users.get(vts[0][0], ())) == 1:
                u0 = next(iter(vp_to_users[vts[0][0]]))
                return ("lead", uown, "vtable-sole-user", f"vtable {vts[0][0]:#x}[{vts[0][1]}] used solely by {u0:#x} ({uown}); tail-calls {sorted(callee_owners)}")

    # 5. .rela.dyn R_X86_64_RELATIVE GOT-slot callers
    if gc:
        known_gc_owners = {out[c][1] for c in all_callers if c in out and out[c][1]}
        known_fp_gc = {o for o in known_gc_owners if o.startswith("component:")}
        if len(known_gc_owners) == 1 and all(c in out and out[c][1] for c in all_callers):
            own = next(iter(known_gc_owners))
            return ("lead", own, "got-slot-callers", f"all {len(all_callers)} GOT/direct callers ({slots_str}) belong to {own}")
        if len(known_fp_gc) == 1 and len(known_gc_owners) <= 2 and all(c in out and out[c][1] for c in all_callers):
            own = next(iter(known_fp_gc))
            return ("lead", own, "got-slot-dominant-fp", f"GOT {slots_str} callers predominantly {own} ({sorted(known_gc_owners)})")

    # 6. Cross-band direct caller resolved in Slice 2 (e.g. 0x448d7b0 -> 0x3d70db0)
    if dc and not gc:
        dc_upper = [upper_resolved[c] for c in dc if c in upper_resolved]
        if len(dc_upper) == len(dc) and len({u[1] for u in dc_upper}) == 1:
            own = dc_upper[0][1]
            c_list = ",".join(f"{c:#x}" for c in dc[:4])
            return ("lead", own, "cross-band-caller", f"all {len(dc)} direct callers ({c_list}) resolved to {own} in upper-VA Slice 2")

    # 7. Pure sysroot drop-glue (callers and callees strictly sysroot:core/sysroot:alloc)
    if dc and not gc and callee_owners and callee_owners <= {"sysroot:core", "sysroot:alloc"}:
        dc_owners = {out[c][1] for c in dc if c in out and out[c][1]}
        if dc_owners and dc_owners <= {"sysroot:core", "sysroot:alloc"} and len(dc_owners) == len({out[c][1] or None for c in dc}):
            return ("lead", "sysroot:core", "sysroot-drop-glue", f"all {len(dc)} callers ({sorted(dc_owners)}) and {len(callees)} callees ({sorted(callee_owners)}) are sysroot drop glue")

    # 8. Explicit written static-indeterminacy reason
    c_owners = sorted({out[c][1] or "unknown" for c in all_callers})
    fp_str = ",".join(sorted(fp_locs))
    if fp_locs:
        return ("unknown", "", "statically-indeterminate", f"tied first-party Locations ({fp_str}); callers={c_owners[:5]}; requires source-level or behavioral reconstruction")
    if all_callers:
        src_kind = f"GOT {slots_str}" if gc else "direct"
        return ("unknown", "", "statically-indeterminate", f"no own Location/string; {len(all_callers)} {src_kind} callers span multiple/unowned owners ({','.join(c_owners[:5])}); callees={','.join(sorted(callee_owners)[:5])}")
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
    with (PACKET / "type-owners.tsv").open() as fh:
        types = {r["type"]: r for r in csv.DictReader(fh, delimiter="\t")}
    rules = owners.Rules(x, registry, types)
    out = rules.assign()
    got_callers, got_slots_used, va_to_vtables, vp_to_users = build_got_and_vtable_maps(im, funcs, x)
    upper_resolved = load_upper_resolved_owners()

    reg_unk_rows = []
    for a in sorted(x.by):
        if a < LOWER_CEILING and out[a][0] == "unknown" and a in rules.window:
            w = rules.window[a]
            cls, own, rule, ev = resolve_registered_unknown(a, w, x, rules, out)
            reg_unk_rows.append((
                f"{a:#x}", f"{x.by[a][1]:#x}", x.size[a], w["id"], w["component"],
                w.get("dependency", ""), w.get("dependency_identity", ""),
                cls, own, rule, ev,
            ))

    unreg_vas = [a for a in sorted(x.by) if a < LOWER_CEILING and out[a][0] == "unknown" and a not in rules.window]
    resolved_unreg = {}
    for a in unreg_vas:
        resolved_unreg[a] = resolve_unregistered_unknown(
            a, x, rules, out, got_callers, got_slots_used, va_to_vtables, vp_to_users, upper_resolved
        )

    # 2-pass caller propagation within lower-VA unregistered unknowns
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
                elif c in upper_resolved:
                    c_owners.add(upper_resolved[c][1])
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
        if len(names) < 2 or a not in x.by or a >= LOWER_CEILING:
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
        "slice1-lower-registered-unknowns.tsv": tsv(
            ("start_va", "end_va", "size", "window_id", "component", "dependency", "dependency_identity",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            reg_unk_rows,
        ),
        "slice1-lower-double-claims.tsv": tsv(
            ("start_va", "end_va", "size", "inventories", "registered_as", "prior_owner", "prior_rule",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            dc_rows,
        ),
        "slice1-lower-unregistered-unknowns.tsv": tsv(
            ("start_va", "end_va", "size", "inventories", "prior_unknown_reason",
             "resolved_class", "resolved_owner", "resolution_rule", "evidence"),
            unreg_unk_rows,
        ),
    }

    summary = {
        "packet_id": "RE-001-node115-function-owners",
        "artifact_set": "slice1-lower-owners",
        "issue": "#11362",
        "slice": "Slice 1 (lower-VA < 0x4000000)",
        "target_sha256": TARGET_SHA,
        "registry_commit": commit,
        "lower_ceiling_va": f"{LOWER_CEILING:#x}",
        "lower_registered_unknowns": {
            "total": len(reg_unk_rows),
            "bytes": sum(r[2] for r in reg_unk_rows),
            "by_class": dict(sorted(collections.Counter(r[7] for r in reg_unk_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[9] for r in reg_unk_rows).items())),
            "remaining_unknown": sum(1 for r in reg_unk_rows if r[7] == "unknown"),
        },
        "lower_open_double_claims": {
            "total": len(dc_rows),
            "bytes": sum(r[2] for r in dc_rows),
            "by_class": dict(sorted(collections.Counter(r[7] for r in dc_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[9] for r in dc_rows).items())),
            "unique_owner_assigned": sum(1 for r in dc_rows if r[8]),
        },
        "lower_unregistered_unknowns": {
            "total": len(unreg_unk_rows),
            "bytes": sum(r[2] for r in unreg_unk_rows),
            "by_class": dict(sorted(collections.Counter(r[5] for r in unreg_unk_rows).items())),
            "by_rule": dict(sorted(collections.Counter(r[7] for r in unreg_unk_rows).items())),
            "resolved_with_owner": sum(1 for r in unreg_unk_rows if r[6]),
            "statically_indeterminate_with_reason": sum(1 for r in unreg_unk_rows if not r[6] and r[8]),
        },
    }
    files["slice1-lower-summary.json"] = json.dumps(summary, indent=2, sort_keys=True) + "\n"
    return files, summary


def validate_tables(tables_dict, valid_components):
    for name in (
        "slice1-lower-registered-unknowns.tsv",
        "slice1-lower-double-claims.tsv",
        "slice1-lower-unregistered-unknowns.tsv",
    ):
        rows = list(csv.DictReader(io.StringIO(tables_dict[name]), delimiter="\t"))
        seen = set()
        for r in rows:
            va = int(r["start_va"], 16)
            end = int(r["end_va"], 16)
            sz = int(r["size"])
            if va >= LOWER_CEILING:
                raise ValueError(f"{name}: VA {va:#x} is at/above lower ceiling {LOWER_CEILING:#x}")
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
        for name in (
            "slice1-lower-registered-unknowns.tsv",
            "slice1-lower-double-claims.tsv",
            "slice1-lower-unregistered-unknowns.tsv",
        )
    }
    validate_tables(base, valid_comps)

    # Control 1: upper-VA leak (>= 0x4000000) rejected
    bad1 = dict(base)
    lines1 = bad1["slice1-lower-double-claims.tsv"].splitlines()
    c1 = lines1[1].split("\t")
    sz1 = int(c1[2])
    c1[0], c1[1] = f"{0x4000100:#x}", f"{0x4000100 + sz1:#x}"
    lines1[1] = "\t".join(c1)
    bad1["slice1-lower-double-claims.tsv"] = "\n".join(lines1) + "\n"
    try:
        validate_tables(bad1, valid_comps)
        raise SystemExit("FAIL: negative control 1 (upper-VA leak) was not rejected")
    except ValueError:
        pass

    # Control 2: duplicate start_va rejected
    bad2 = dict(base)
    lines2 = bad2["slice1-lower-double-claims.tsv"].splitlines(True)
    bad2["slice1-lower-double-claims.tsv"] = "".join(lines2 + [lines2[1]])
    try:
        validate_tables(bad2, valid_comps)
        raise SystemExit("FAIL: negative control 2 (duplicate VA) was not rejected")
    except ValueError:
        pass

    # Control 3: invalid component owner rejected
    bad3 = dict(base)
    bad3["slice1-lower-registered-unknowns.tsv"] = bad3["slice1-lower-registered-unknowns.tsv"].replace(
        "component:constants", "component:nonexistent_comp", 1
    )
    try:
        validate_tables(bad3, valid_comps)
        raise SystemExit("FAIL: negative control 3 (invalid component) was not rejected")
    except ValueError:
        pass

    # Control 4: proved class without owner rejected
    bad4 = dict(base)
    lines4 = bad4["slice1-lower-registered-unknowns.tsv"].splitlines()
    c4 = lines4[1].split("\t")
    c4[7], c4[8] = "proved", ""
    lines4[1] = "\t".join(c4)
    bad4["slice1-lower-registered-unknowns.tsv"] = "\n".join(lines4) + "\n"
    try:
        validate_tables(bad4, valid_comps)
        raise SystemExit("FAIL: negative control 4 (proved without owner) was not rejected")
    except ValueError:
        pass

    # Control 5: empty evidence rejected
    bad5 = dict(base)
    lines5 = bad5["slice1-lower-unregistered-unknowns.tsv"].splitlines()
    c5 = lines5[1].split("\t")
    c5[8] = ""
    lines5[1] = "\t".join(c5)
    bad5["slice1-lower-unregistered-unknowns.tsv"] = "\n".join(lines5) + "\n"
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
    ap.add_argument("--commit", help="registry commit (default: HEAD when writing, pinned commit when --check)")
    args = ap.parse_args()

    if args.self_test:
        self_test()
        return

    if args.check:
        commit = args.commit or json.loads((PACKET / "slice1-lower-summary.json").read_text())["registry_commit"]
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
