#!/usr/bin/env python3
"""RE-002 #11388: Binary-backed written-reason ledger for the 14 remaining uncompared z_forks Location-FDEs.

Static only. Authenticates Linux x86-64 node #115 (a6e2897c...b5301), verifies exact
.eh_frame FDE extents, .text body SHA-256 digests, .rela.dyn vtable slots, direct
callsites, Location xrefs, live byte-window registry coverage, and prior diagnostic
packet references for every uncompared z_forks Location-FDE. Pure Python stdlib.
"""
from __future__ import annotations

import argparse
import bisect
import copy
import hashlib
import json
import pathlib
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[3]
HERE = pathlib.Path(__file__).resolve().parent
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

# Explicit per-FDE binary-backed technical reasons why each of the 14 remaining
# Location-referencing z_forks FDEs is not yet relocation-qualified.
REASONS = {
    0x2A9A390: {
        "fork": "hyper-fork",
        "family": "pool_drop_and_insert",
        "inferred_role": "drop_in_place<Pooled<PoolClient<Body>>> (inlined Drop::drop + drop glue)",
        "prior_packets": [
            "research/work-items/RE-002-node115-i11388-pair-a",
            "research/work-items/RE-002-node115-part-vendored-crates-13-hyper-client-map",
        ],
        "reason": (
            "ThinLTO inlines the 1,335 B PoolClient Drop::drop body (already matched at 0x171f2a0) "
            "into the 243 B drop glue (already matched at 0x16b6980) with a shared multi-pad LSDA "
            "(0x256ef8, 21 call-site rows) across 23 direct caller sites; isolated hyper-fork builds "
            "emit the drop glue and Drop::drop out of line instead of fusing them."
        ),
    },
    0x1723760: {
        "fork": "hyper-fork",
        "family": "pool_drop_and_insert",
        "inferred_role": "hyper_fork::client::pool::Checkout::poll (vtable slot 0x640e100)",
        "prior_packets": [
            "research/work-items/RE-002-node115-i11388-pair-a",
        ],
        "reason": (
            "Async pool::Checkout::poll instantiation (src/client/pool.rs:450,755,764) behind "
            "vtable slot 0x640e100; ThinLTO inlines caller-specific WeakOpt/Mutex lock guards and "
            "tracing log branches across crate boundaries that standalone hyper-fork probes outline."
        ),
    },
    0x173BE30: {
        "fork": "hyper-fork",
        "family": "h2_and_conn_handshake",
        "inferred_role": "hyper_fork::proto::h2::client::handshake poll",
        "prior_packets": [
            "research/work-items/RE-001-node115-h2-writer-poll",
            "research/work-items/RE-001-node115-http-client-units",
        ],
        "reason": (
            "5,484 B h2 client handshake coroutine spanning src/common/exec.rs and "
            "src/proto/h2/client.rs (7 Location xrefs, 25 direct callees); its state layout and "
            "inline decisions depend on the enclosing node's concrete h2/tokio/TLS stream type "
            "and cross-crate ThinLTO partition."
        ),
    },
    0x2B0B1C0: {
        "fork": "hyper-fork",
        "family": "pool_drop_and_insert",
        "inferred_role": "hyper_fork::client::pool::PoolInner::put (boxed executor arm, vtable 0x64491e0)",
        "prior_packets": [
            "research/work-items/RE-002-node115-i11388-pair-a",
        ],
        "reason": (
            "6,793 B boxed-executor variant of PoolInner::put (src/client/pool.rs + src/common/exec.rs, "
            "9 Location xrefs) allocating a 48 B boxed IdleTask with vtable 0x64491e0 (vs the matched "
            "5,618 B peer 0x171e817); exact register/inline schedule depends on whole-program ThinLTO "
            "import limits across hyper-fork, tokio, and tracing."
        ),
    },
    0x2B73C20: {
        "fork": "hyper-fork",
        "family": "h2_and_conn_handshake",
        "inferred_role": "hyper_fork::client::conn::Builder::handshake poll (h1/h2 dual stream)",
        "prior_packets": [
            "research/work-items/RE-002-node115-part-vendored-crates-13-hyper-conn-map",
            "research/work-items/RE-002-node115-dep-vendored-crates-futures-channel-proof",
        ],
        "reason": (
            "10,509 B connection handshake state machine spanning src/client/conn.rs, exec.rs, "
            "h1/conn.rs, and h2/client.rs (11 Location xrefs, 40 direct callees); cross-crate ThinLTO "
            "inlining of futures-channel, h2, and tokio IO traits diverges from isolated probe CGUs."
        ),
    },
    0x15B1340: {
        "fork": "hyper-fork",
        "family": "client_connect_to_triple",
        "inferred_role": "hyper_fork::client::Client::connect_to future poll (instantiation 1)",
        "prior_packets": [
            "research/work-items/RE-002-node115-hyper-client-objects",
            "research/work-items/RE-002-node115-hyper-fork-unit-sweep",
        ],
        "reason": (
            "11,321 B Client::connect_to async state machine (9 Location xrefs across client.rs, "
            "conn.rs, h1/io.rs, h2/client.rs); randomized CGU/driver sweep in "
            "RE-002-node115-hyper-client-objects reached 11,199 B (-122 B) because the full node's "
            "ThinLTO partition and connector/executor inlining graph are not reproduced by isolated probes."
        ),
    },
    0x16F7EC0: {
        "fork": "hyper-fork",
        "family": "client_connect_to_triple",
        "inferred_role": "hyper_fork::client::Client::connect_to future poll (instantiation 2)",
        "prior_packets": [
            "research/work-items/RE-002-node115-hyper-client-objects",
        ],
        "reason": (
            "11,346 B sibling Client::connect_to async state machine (10 Location xrefs across "
            "client.rs, conn.rs, h1/io.rs, h2/client.rs); randomized CGU/driver sweep in "
            "RE-002-node115-hyper-client-objects reached 11,243 B (-103 B) under the same cross-crate "
            "ThinLTO partition and connector/executor inlining boundary as 0x15b1340."
        ),
    },
    0x15C5390: {
        "fork": "hyper-fork",
        "family": "client_send_request_triple",
        "inferred_role": "hyper_fork::client::Client::retryably_send_request poll (vtable 0x64008b0)",
        "prior_packets": [
            "research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census",
            "research/work-items/RE-012-node115-vault-summaries-cache-writers",
        ],
        "reason": (
            "11,698 B Future::poll behind vtable 0x64008b0 (7 Location xrefs in client.rs and "
            "pool.rs, 0 direct callsites); couples hyper-fork client retry/pool state with "
            "caller-specific Connector/Body types and tracing+log branches under whole-node ThinLTO."
        ),
    },
    0x1737FC0: {
        "fork": "hyper-fork",
        "family": "client_send_request_triple",
        "inferred_role": "hyper_fork::client::Client::retryably_send_request poll (vtable 0x640e010)",
        "prior_packets": [
            "research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census",
            "research/work-items/RE-012-node115-vault-summaries-cache-writers",
        ],
        "reason": (
            "12,868 B Future::poll behind vtable 0x640e010 (8 Location xrefs in client.rs, pool.rs, "
            "and exec.rs, 0 direct callsites); sibling instantiation of 0x15c5390 with boxed executor "
            "and cross-crate tracing+log ThinLTO inlining not reproducible in single-crate probes."
        ),
    },
    0x2B43290: {
        "fork": "hyper-fork",
        "family": "client_connect_to_triple",
        "inferred_role": "hyper_fork::client::Client::connect_to future poll (instantiation 3 with pool+exec)",
        "prior_packets": [
            "research/work-items/RE-002-futures-conn-drop",
            "research/work-items/RE-002-hyper-dispatch-channel",
        ],
        "reason": (
            "16,838 B Client::connect_to instantiation spanning 6 files (client.rs, conn.rs, pool.rs, "
            "exec.rs, h1/io.rs, h2/client.rs; 12 Location xrefs, 52 direct callees) where ThinLTO "
            "fuses pool checkout, boxed executor dispatch, and h1/h2 connection setup into one poll."
        ),
    },
    0x2B05410: {
        "fork": "hyper-fork",
        "family": "h1_dispatcher_twin",
        "inferred_role": "hyper_fork::proto::h1::dispatch::Dispatcher::poll_inner (stream twin 1)",
        "prior_packets": [
            "research/work-items/RE-002-i3929-elf-body-switches",
            "research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census",
        ],
        "reason": (
            "17,153 B HTTP/1 client dispatcher poll (26 Location xrefs in body.rs, h1/conn.rs, "
            "h1/dispatch.rs); twin of 0x14ddb10 specialized over the node's concrete TLS/TCP stream "
            "with cross-crate ThinLTO inlining of tokio IO, native-tls, and tracing+log instrumentation."
        ),
    },
    0x14DDB10: {
        "fork": "hyper-fork",
        "family": "h1_dispatcher_twin",
        "inferred_role": "hyper_fork::proto::h1::dispatch::Dispatcher::poll_inner (stream twin 2)",
        "prior_packets": [
            "research/work-items/RE-002-h1-poll-catch",
            "research/work-items/RE-002-i3929-elf-body-switches",
        ],
        "reason": (
            "17,202 B HTTP/1 client dispatcher poll (identical 26 Location xrefs to 0x2b05410); "
            "second concrete IO stream specialization whose body depends on cross-crate ThinLTO "
            "inlining of tokio/TLS read-write loops and tracing+log branches."
        ),
    },
    0x2B0CC50: {
        "fork": "hyper-fork",
        "family": "client_send_request_triple",
        "inferred_role": "hyper_fork::client::Client::retryably_send_request poll (vtable 0x6449070)",
        "prior_packets": [
            "research/work-items/RE-002-i3929-hyper-fork-tls-tracing-log-census",
            "research/work-items/RE-012-node115-vault-summaries-cache-writers",
        ],
        "reason": (
            "18,818 B Future::poll behind vtable 0x6449070 (12 Location xrefs across client.rs, "
            "conn.rs, pool.rs, exec.rs, 0 direct callsites); largest retryably_send_request "
            "instantiation fusing conn setup, pool management, and boxed executor under whole-node ThinLTO."
        ),
    },
    0x2A1FD20: {
        "fork": "reth-rpc-eth-types",
        "family": "eth_fee_history_poll",
        "inferred_role": "eth_feeHistory async handler poll (inlining src/fee_history.rs:68,70)",
        "prior_packets": [
            "research/work-items/RE-002-i11388-fee-history-drop-inlining",
            "research/work-items/RE-001-node115-fee-history-reward-construction",
        ],
        "reason": (
            "8,013 B outer eth_feeHistory coroutine (vtable 0x64455a8) that inlines "
            "reth-rpc-eth-types/src/fee_history.rs:68:13 and 70:43; 9-configuration negative study in "
            "RE-002-i11388-fee-history-drop-inlining reached 7,862 B (0.7481 skeleton ratio) because "
            "#115 outlines 7 drop/helper callees (0x29e4c10, 0x29eaf30, 0x29e7380, 0x29ef330, "
            "0x230e6e0, 0x2310540, 0x14258d0) that isolated harnesses inline. Core reward construction "
            "and ordered percentile selection semantics are independently verified in "
            "RE-011-node115-fee-history-reward-source and implemented in src/reth-rpc-eth-types."
        ),
    },
}


def load_json(path: pathlib.Path) -> dict:
    def _unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate JSON key: {k!r} in {path}")
            out[k] = v
        return out

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique)


def covered_bytes(intervals: list[tuple[int, int]], start: int, end: int) -> int:
    i = bisect.bisect_left(intervals, (start, -1))
    while i > 0 and intervals[i - 1][1] > start:
        i -= 1
    got, cur = 0, start
    for a, b in intervals[i:]:
        if a >= end:
            break
        lo, hi = max(a, cur), min(b, end)
        if hi > lo:
            got += hi - lo
            cur = hi
    return got


def parse_fde_bounds(raw: bytes, eh_frame: dict, fde_va: int) -> tuple[int, int]:
    off = eh_frame["offset"] + (fde_va - eh_frame["address"])
    length, cie_ptr = struct.unpack_from("<II", raw, off)
    if length == 0 or length == 0xFFFFFFFF or cie_ptr == 0:
        raise ValueError(f"invalid FDE header at {fde_va:#x}")
    pc_begin_rel, pc_range = struct.unpack_from("<iI", raw, off + 8)
    pc_begin = (fde_va + 8 + pc_begin_rel) & 0xFFFFFFFFFFFFFFFF
    return pc_begin, pc_begin + pc_range


def parse_rela_dyn_relative_targets(raw: bytes, rela_dyn: dict, target_set: set[int]) -> dict[int, list[int]]:
    slots: dict[int, list[int]] = {t: [] for t in target_set}
    off, size = rela_dyn["offset"], rela_dyn["size"]
    for pos in range(off, off + size, 24):
        r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
        if (r_info & 0xFFFFFFFF) == 8 and r_addend in target_set:
            slots[r_addend].append(r_offset)
    return {k: sorted(v) for k, v in slots.items()}


def scan_direct_callsites(raw: bytes, text: dict, target_set: set[int]) -> dict[int, int]:
    counts: dict[int, int] = {t: 0 for t in target_set}
    t_off, t_va, t_sz = text["offset"], text["address"], text["size"]
    buf = raw[t_off : t_off + t_sz]
    for pos in range(len(buf) - 5):
        op = buf[pos]
        if op == 0xE8 or op == 0xE9:
            rel = struct.unpack_from("<i", buf, pos + 1)[0]
            dst = t_va + pos + 5 + rel
            if dst in counts:
                counts[dst] += 1
    return counts


def build_records(repo_root: pathlib.Path) -> dict:
    target_path = repo_root / TARGET_REL
    raw = target_path.read_bytes()
    got_sha = hashlib.sha256(raw).hexdigest()
    if got_sha != TARGET_SHA256:
        raise ValueError(f"target sha256 mismatch: {got_sha} != {TARGET_SHA256}")

    sys.path.insert(0, str(repo_root / "tools"))
    try:
        import byte_progress
        import elf_index
    finally:
        sys.path.pop(0)

    secs_list, unwind_entries = elf_index.unwind_index(raw)
    secs = {s["name"]: s for s in secs_list}
    text = secs[".text"]
    eh_frame = secs[".eh_frame"]
    rela_dyn = secs[".rela.dyn"]
    unwind_by_start = {e["start"]: e["fde"] for e in unwind_entries}

    reg = byte_progress.load_registry(repo_root)
    intervals = sorted((w["start"], w["end"]) for w in reg["windows"])

    fork_prov = load_json(repo_root / "research/work-items/RE-002-node115-private-forks-provenance/records.json")
    all_unmatched: dict[int, dict] = {}
    for fork_name, pinfo in sorted(fork_prov["forks"].items()):
        fdes: dict[int, dict] = {}
        for loc in pinfo["locations"]:
            tag = f"{loc['file']}:{loc['line']}:{loc['col']}"
            for x in loc.get("xref_sites", []):
                s, e = int(x["fde_start"], 16), int(x["fde_end"], 16)
                rec = fdes.setdefault(s, {"end": e, "locations": set()})
                rec["locations"].add(tag)
        for s, info in fdes.items():
            cov = covered_bytes(intervals, s, info["end"])
            if cov != info["end"] - s:
                all_unmatched[s] = {
                    "fork": fork_name,
                    "start": s,
                    "end": info["end"],
                    "covered_bytes": cov,
                    "locations": sorted(info["locations"]),
                }

    target_set = set(all_unmatched.keys())
    if target_set != set(REASONS.keys()):
        missing = sorted(hex(x) for x in target_set - set(REASONS.keys()))
        extra = sorted(hex(x) for x in set(REASONS.keys()) - target_set)
        raise ValueError(f"unmatched fork FDE set mismatch: missing={missing}, extra={extra}")

    vtable_slots = parse_rela_dyn_relative_targets(raw, rela_dyn, target_set)
    callsites = scan_direct_callsites(raw, text, target_set)

    entries_out = []
    for s in sorted(all_unmatched.keys(), key=lambda a: (all_unmatched[a]["fork"], all_unmatched[a]["end"] - a, a)):
        info = all_unmatched[s]
        meta = REASONS[s]
        if meta["fork"] != info["fork"]:
            raise ValueError(f"fork mismatch at {s:#x}: {meta['fork']} vs {info['fork']}")
        fde_va = unwind_by_start.get(s)
        if fde_va is None:
            raise ValueError(f"missing .eh_frame_hdr entry for {s:#x}")
        pc_begin, pc_end = parse_fde_bounds(raw, eh_frame, fde_va)
        if pc_begin != s or pc_end != info["end"]:
            raise ValueError(f"FDE extent mismatch at {s:#x}: ({pc_begin:#x}, {pc_end:#x}) vs ({s:#x}, {info['end']:#x})")
        body_off = text["offset"] + (s - text["address"])
        body = raw[body_off : body_off + (pc_end - pc_begin)]
        body_sha = hashlib.sha256(body).hexdigest()

        # Verify every cited prior packet exists and mentions the address (hex without 0x)
        addr_hex = f"{s:x}"
        for pkt_rel in meta["prior_packets"]:
            pkt_dir = repo_root / pkt_rel
            readme = pkt_dir / "README.md"
            if not readme.is_file():
                raise ValueError(f"missing prior packet README: {pkt_rel}")
            haystack = readme.read_text(encoding="utf-8", errors="ignore").lower()
            if addr_hex not in haystack:
                raise ValueError(f"prior packet {pkt_rel}/README.md does not mention 0x{addr_hex}")

        entries_out.append({
            "fork": info["fork"],
            "family": meta["family"],
            "fde_start": f"{s:#x}",
            "fde_end": f"{pc_end:#x}",
            "size": pc_end - pc_begin,
            "covered_bytes": info["covered_bytes"],
            "status": "uncompared_with_written_reason",
            "body_sha256": body_sha,
            "inferred_role": meta["inferred_role"],
            "location_count": len(info["locations"]),
            "source_files": sorted({loc.split(":")[0] for loc in info["locations"]}),
            "locations": info["locations"],
            "direct_callsites_in_text": callsites[s],
            "rela_dyn_relative_slots": [f"{slot:#x}" for slot in vtable_slots[s]],
            "prior_packets": meta["prior_packets"],
            "written_reason": meta["reason"],
        })

    by_fork = {}
    for row in entries_out:
        by_fork[row["fork"]] = by_fork.get(row["fork"], 0) + 1

    return {
        "schema_version": 1,
        "issue": "#11388",
        "target": {
            "path": TARGET_REL,
            "sha256": TARGET_SHA256,
            "size_bytes": len(raw),
        },
        "summary": {
            "uncompared_location_fdes_total": len(entries_out),
            "uncompared_bytes_total": sum(r["size"] for r in entries_out),
            "uncompared_by_fork": by_fork,
            "all_have_written_reason": all(bool(r["written_reason"].strip()) for r in entries_out),
            "claims_byte_match_or_gate_change": False,
        },
        "entries": entries_out,
    }


def assert_invariants(doc: dict, repo_root: pathlib.Path | None = None) -> None:
    if doc["target"]["sha256"] != TARGET_SHA256:
        raise ValueError("target sha256 mismatch")
    if doc["summary"]["claims_byte_match_or_gate_change"] is not False:
        raise ValueError("packet must not claim byte match or gate change")
    entries = doc["entries"]
    if len(entries) != 14:
        raise ValueError(f"expected 14 remaining z_forks FDEs, got {len(entries)}")
    seen = set()
    total_bytes = 0
    for r in entries:
        s = int(r["fde_start"], 16)
        e = int(r["fde_end"], 16)
        if s in seen:
            raise ValueError(f"duplicate FDE {s:#x}")
        seen.add(s)
        if e <= s or e - s != r["size"] or r["covered_bytes"] >= r["size"]:
            raise ValueError(f"invalid FDE span {r}")
        if r["status"] != "uncompared_with_written_reason":
            raise ValueError(f"invalid status for {s:#x}: {r['status']}")
        if len(r["body_sha256"]) != 64:
            raise ValueError(f"invalid body_sha256 for {s:#x}")
        if len(r["written_reason"].strip()) < 40:
            raise ValueError(f"written_reason too short for {s:#x}")
        if not r["prior_packets"]:
            raise ValueError(f"missing prior_packets for {s:#x}")
        if repo_root is not None:
            for pkt_rel in r["prior_packets"]:
                if not (repo_root / pkt_rel / "README.md").is_file():
                    raise ValueError(f"missing prior packet README: {pkt_rel}")
        total_bytes += r["size"]
    if total_bytes != doc["summary"]["uncompared_bytes_total"]:
        raise ValueError("uncompared_bytes_total mismatch")
    if doc["summary"]["uncompared_location_fdes_total"] != len(entries):
        raise ValueError("uncompared_location_fdes_total mismatch")


def run_negative_controls(doc: dict, repo_root: pathlib.Path) -> list[str]:
    caught = []

    def expect_fail(name: str, fn):
        try:
            fn()
        except ValueError:
            caught.append(name)
            return
        raise AssertionError(f"negative control {name} did not fail closed")

    d1 = copy.deepcopy(doc)
    d1["target"]["sha256"] = "0" * 64
    expect_fail("tampered_target_sha256", lambda: assert_invariants(d1, repo_root))

    d2 = copy.deepcopy(doc)
    d2["entries"] = d2["entries"][:-1]
    expect_fail("missing_unmatched_fde", lambda: assert_invariants(d2, repo_root))

    d3 = copy.deepcopy(doc)
    d3["entries"][0]["size"] -= 1
    expect_fail("wrong_fde_extent", lambda: assert_invariants(d3, repo_root))

    d4 = copy.deepcopy(doc)
    d4["entries"][0]["body_sha256"] = "short"
    expect_fail("tampered_body_sha256", lambda: assert_invariants(d4, repo_root))

    d5 = copy.deepcopy(doc)
    d5["entries"][0]["written_reason"] = "todo"
    expect_fail("empty_technical_reason", lambda: assert_invariants(d5, repo_root))

    d6 = copy.deepcopy(doc)
    d6["entries"][0]["prior_packets"] = ["research/work-items/RE-NONEXISTENT-99999"]
    expect_fail("missing_prior_packet_path", lambda: assert_invariants(d6, repo_root))

    d7 = copy.deepcopy(doc)
    d7["entries"][0]["status"] = "matched"
    expect_fail("fabricated_match_status", lambda: assert_invariants(d7, repo_root))

    return sorted(caught)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    live = build_records(ROOT)
    assert_invariants(live, ROOT)
    out_path = HERE / "records.json"
    if args.write:
        out_path.write_text(json.dumps(live, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    elif out_path.is_file():
        snap = load_json(out_path)
        assert_invariants(snap, ROOT)
        if snap != live:
            raise ValueError("committed records.json differs from live node #115 computation")

    s = live["summary"]
    print(
        f"VERIFIED RE-002-i11388-remaining-14-fdes: "
        f"{s['uncompared_location_fdes_total']}/14 uncompared z_forks Location-FDEs "
        f"({s['uncompared_bytes_total']} B: {s['uncompared_by_fork']}), "
        f"all_have_written_reason={s['all_have_written_reason']}."
    )
    if args.self_test:
        caught = run_negative_controls(live, ROOT)
        print(f"Negative controls rejected ({len(caught)}/7): {', '.join(caught)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
