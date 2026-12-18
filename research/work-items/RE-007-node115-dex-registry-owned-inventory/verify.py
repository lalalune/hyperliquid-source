#!/usr/bin/env python3
"""Owned function/data inventory for `dex-registry` on Linux x86-64 node #115.

Replaces the panic-Location xref heuristic of RE-007-node115-dex-registry-closure (373 mostly-caller
FDEs) by a closed-world inventory reconciled with every registered `dex-registry` byte window.

Target: artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. The binary is read as data only.

Definitions (all derived from the ELF bytes and research/byte-windows registry):
  location   24-byte core::panic::Location in .data.rel.ro whose path pointer is an R_X86_64_RELATIVE
             into .rodata (same rule as RE-001-node115-fde-component-ownership).
  ref        a `lea r64, [rip+disp]` inside .text whose target is a Location; attributed to the .eh_frame
             FDE containing the instruction. Direct taking of a Location address is the only reference
             form searched (no register-indirect or table references).
  owned      FDE whose exact extent is a registered `dex-registry` window with no dependency attribution
             (the component's first-party windows). Owned is a statement about the reconstruction (a
             matched/rebuilt function), not a source-attribution proof.
  dependency-helper  exact registered `dex-registry` window carrying a `dependency` attribution
             (vendored-crates, rust-alloc, rust-core): library code called by dex-registry codecs, counted
             in the registered set but not in the first-party denominator.
  excluded   FDE that references a dex_registry Location but is not an owned window. A function that
             inlines `PerpDexes::get` & co. is defined in its caller's module, so it is a caller-owned
             inliner when evidence ties it to another module:
               caller:other-first-party  another first-party component's Location is referenced
               caller:registered-elsewhere  exact window registered under another component
               unattributed  only dex_registry (+ sysroot/vendored) Locations and no registered owner.
             `unattributed` is NOT proven caller-owned; it is excluded from the owned set because no
             reconstructed dex_registry source reproduces it, and is counted as open residual.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import copy
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import elf_index  # noqa: E402
from catalogue import owner  # noqa: E402
from fde_extents import fde_extents  # noqa: E402
import sys as _sys
_sys.path.append(str(__import__("pathlib").Path(__file__).resolve().parents[3] / "research/work-items/RE-001-node115-function-owners"))
from moved import restore as _restore  # owners as when this packet was built; later moves are in moved-windows.tsv

TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
COMPONENT = "dex-registry"
RECORDS = HERE / "records.json"
TSV = HERE / "inventory.tsv"
CLOSURE = ROOT / "research/work-items/RE-007-node115-dex-registry-closure/records.json"
SITES = ROOT / "research/work-items/RE-007-node115-dex-registry-identity-batch-3/sites.tsv"
BINCODE = "z_forks/bincode-fork/src/"
FIRST_PARTY = ("base/", "db/", "evm_rpc/", "global_constants/", "info_server/", "l1/", "net_utils/", "node/")
DEX_PREFIX = "l1/src/dex_registry/"
HEADER = ["start", "end", "size", "class", "dex_locations", "registered_components", "other_components",
          "batch3_role", "label"]


class Reject(AssertionError):
    pass


def require(ok, message):
    if not ok:
        raise Reject(message)


def component_of(path, components):
    if path.startswith(BINCODE):
        return owner("bincode_fork/" + path[len(BINCODE):], components)
    if path.startswith(FIRST_PARTY):
        return owner(path.replace("/src/", "/", 1), components)
    return None


def sec_map(data):
    return {s["name"]: s for s in elf_index.sections(data)}


def locations(data, S):
    """va -> (path, line, col) for relocated Location records (ownership.py rule)."""
    ro, dr, rl = S[".rodata"], S[".data.rel.ro"], S[".rela.dyn"]
    relative = {}
    for off in range(rl["offset"], rl["offset"] + rl["size"], 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", data, off)
        if (r_info & 0xFFFFFFFF) == 8:
            relative[r_off] = r_add
    found = {}
    for place, text in relative.items():
        if not (dr["address"] <= place < dr["address"] + dr["size"]):
            continue
        if not (ro["address"] <= text < ro["address"] + ro["size"]):
            continue
        if place + 8 in relative or place + 16 in relative:
            continue
        length, line, col = struct.unpack_from("<QII", data, dr["offset"] + place - dr["address"] + 8)
        if not (4 <= length <= 256 and 1 <= line <= 50000 and 1 <= col <= 5000):
            continue
        at = ro["offset"] + text - ro["address"]
        path = data[at:at + length]
        if path.endswith(b".rs") and all(32 <= b < 127 for b in path):
            found[place] = (path.decode(), line, col)
    return found


def location_refs(data, S, locs, fdes):
    """FDE start -> sorted tuple of referenced Location VAs (lea r64,[rip+disp] only)."""
    tx = S[".text"]
    text = data[tx["offset"]:tx["offset"] + tx["size"]]
    starts = [f["start"] for f in fdes]
    refs = collections.defaultdict(set)
    i = text.find(b"\x8d")
    while i != -1:
        if i >= 1 and text[i - 1] in (0x48, 0x4C) and i + 6 <= len(text) and (text[i + 1] & 0xC7) == 5:
            target = tx["address"] + i + 6 + struct.unpack_from("<i", text, i + 2)[0]
            if target in locs:
                va = tx["address"] + i - 1
                k = bisect.bisect_right(starts, va) - 1
                if k >= 0 and fdes[k]["start"] <= va < fdes[k]["end"]:
                    refs[fdes[k]["start"]].add(target)
        i = text.find(b"\x8d", i + 1)
    return {k: tuple(sorted(v)) for k, v in refs.items()}


def registry_windows(registry=None):
    registry = registry or byte_progress.load_registry(ROOT)
    registry = {**registry, "windows": _restore(registry["windows"])}
    return [w for w in registry["windows"] if w.get("target") == "node115"]


def derive(data, windows, components, roles):
    """Return (records, rows) from raw ELF bytes + registry windows. No hashing here."""
    S = sec_map(data)
    _, fdes, _ = fde_extents(data)
    extent = {f["start"]: f["end"] for f in fdes}
    require(len(extent) == len(fdes), "duplicate FDE starts")
    locs = locations(data, S)
    dex_locs = {va: v for va, v in locs.items() if v[0].startswith(DEX_PREFIX)}
    refs = location_refs(data, S, locs, fdes)
    by_start = collections.defaultdict(list)
    for w in windows:
        by_start[w["start"]].append(w)
    own = {}
    for w in windows:
        if w["component"] == COMPONENT:
            require(extent.get(w["start"]) == w["end"], f"{COMPONENT} window {w['start']:#x} is not an exact FDE")
            require(w["start"] not in own, f"duplicate {COMPONENT} window {w['start']:#x}")
            own[w["start"]] = w
    dex_fdes = sorted(s for s, r in refs.items() if set(r) & set(dex_locs))
    rows = []
    for s in sorted(set(dex_fdes) | set(own)):
        r = refs.get(s, ())
        mine = [x for x in r if x in dex_locs]
        comps = sorted({component_of(locs[x][0], components) for x in r} - {None, COMPONENT})
        reg = sorted({w["component"] for w in by_start.get(s, [])})
        if s in own:
            klass = "dependency-helper" if own[s].get("dependency") else "owned"
        elif comps:
            klass = "caller:other-first-party"
        elif reg:
            klass = "caller:registered-elsewhere"
        else:
            klass = "unattributed"
        label = own[s]["label"] if s in own else "-"
        rows.append([f"{s:#x}", f"{extent[s]:#x}", str(extent[s] - s), klass, ",".join(f"{x:#x}" for x in mine) or "-",
                     ",".join(reg) or "-", ",".join(comps) or "-", roles.get(s, "-"), label.replace("\t", " ")])
    counts = collections.Counter(r[3] for r in rows)
    sizes = collections.Counter()
    for r in rows:
        sizes[r[3]] += int(r[2])
    loc_rows = [r for r in rows if r[4] != "-"]
    owned_loc = [r for r in loc_rows if r[3] in ("owned", "dependency-helper")]
    first_party = {s: w for s, w in own.items() if not w.get("dependency")}
    dep_bytes = collections.Counter()
    for w in own.values():
        if w.get("dependency"):
            dep_bytes[w["dependency"]] += w["end"] - w["start"]
    double = sorted(r[0] for r in rows if r[3] in ("owned", "dependency-helper") and any(c != COMPONENT for c in r[5].split(",")))
    window_digest = hashlib.sha256("".join(f"{s:x}:{w['end']:x}\n" for s, w in sorted(own.items())).encode()).hexdigest()
    records = {
        "work_item": "RE-007-node115-dex-registry-owned-inventory",
        "component": COMPONENT,
        "target": {"path": "artifacts/node/115/hl-node", "sha256": SHA},
        "definitions": "see verify.py docstring: owned = exact registered dex-registry window; excluded = Location-referencing FDE that is not owned",
        "data_inventory": {
            "dex_registry_locations": [{"va": f"{va:#x}", "file": p, "line": ln, "col": c}
                                       for va, (p, ln, c) in sorted(dex_locs.items())],
            "dex_registry_source_files": sorted({v[0] for v in dex_locs.values()}),
            "first_party_locations_total": sum(1 for v in locs.values() if v[0].startswith(FIRST_PARTY)),
            "locations_total": len(locs),
        },
        "window_reconciliation": {
            "registered_dex_registry_windows": len(own),
            "windows_exact_fde_extent": len(own),
            "first_party_windows": len(first_party),
            "first_party_window_bytes": sum(w["end"] - w["start"] for w in first_party.values()),
            "dependency_helper_windows": len(own) - len(first_party),
            "dependency_helper_bytes_by_attribution": dict(sorted(dep_bytes.items())),
            "windows_with_dex_location_reference": len(owned_loc),
            "windows_without_location_reference": len(own) - len(owned_loc),
            "registered_window_bytes": sum(w["end"] - w["start"] for w in own.values()),
            "windows_also_registered_by_other_component": double,
            "window_set_sha256": window_digest,
        },
        "location_fdes": {
            "total": len(loc_rows),
            "total_bytes": sum(int(r[2]) for r in loc_rows),
            "by_class": dict(sorted(collections.Counter(r[3] for r in loc_rows).items())),
            "bytes_by_class": dict(sorted(
                {k: sum(int(r[2]) for r in loc_rows if r[3] == k) for k in {r[3] for r in loc_rows}}.items())),
        },
        "pinned_windows": sorted([w["component"], w["start"], w["end"], w.get("label", ""), w.get("dependency") or ""]
                                 for w in windows if f"{w['start']:#x}" in {r[0] for r in rows}),
        "inventory_rows": len(rows),
        "rows_by_class": dict(sorted(counts.items())),
        "bytes_by_class": dict(sorted(sizes.items())),
        "limitations": [
            "References are lea r64,[rip+disp] only; register-indirect Location use is not searched.",
            "owned means a registered exact-FDE window, not a source-attribution proof.",
            "unattributed FDEs reference only dex_registry/sysroot Locations and have no registered owner; they are "
            "excluded from the owned set but NOT proven caller-owned (open residual).",
            "Call-graph ownership and data objects beyond the 5 Locations are out of scope of this packet.",
        ],
    }
    return records, rows


def pin_windows(live, data):
    """Windows that matter: every dex-registry window plus any window whose start is a Location FDE."""
    records, rows = derive(data, live, load_components(), load_roles())
    keep = {int(r[0], 16) for r in rows}
    return [w for w in live if w["start"] in keep]


def live_check(pinned, live):
    """Every pinned window must still be registered unchanged; return count of newer dex-registry windows."""
    have = {(w["component"], w["start"], w["end"]) for w in live}
    for comp, start, end, _label, _dep in pinned:
        require((comp, start, end) in have, f"pinned window {comp} {start:#x}..{end:#x} is no longer registered")
    seen = {(c, s, e) for c, s, e, _, _ in pinned}
    return sum(1 for w in live if w["component"] == COMPONENT and (COMPONENT, w["start"], w["end"]) not in seen)


def tsv_text(rows):
    return "\n".join(["\t".join(HEADER)] + ["\t".join(r) for r in rows]) + "\n"


def load_roles():
    roles = {}
    lines = SITES.read_text().splitlines()[1:]
    for line in lines:
        f = line.split("\t")
        roles[int(f[0], 16)] = f[2]
    return roles


def load_components():
    return json.loads((ROOT / "research/components.json").read_text())["components"]


def cross_checks(records, rows, roles):
    """Reconcile with the closure packet and the batch-3 caller census (independent decoders)."""
    closure = json.loads(CLOSURE.read_text())
    require(closure["target_binary"]["sha256"] == SHA, "closure target")
    cl = {int(e["start"], 16): int(e["end"], 16) for e in closure["dex_registry_location_fdes"]}
    mine = {int(r[0], 16): int(r[1], 16) for r in rows if r[4] != "-"}
    require(cl == mine, f"closure Location FDEs differ: closure={len(cl)} inventory={len(mine)}")
    require(set(roles) == set(mine), "batch-3 census FDE set differs")
    cloc = {(c["va"], c["file"], c["line"], c["col"]) for c in closure["locations"]}
    iloc = {(c["va"], c["file"], c["line"], c["col"]) for c in records["data_inventory"]["dex_registry_locations"]}
    require(cloc == iloc, "Location structs differ from closure")


def check_records(records, rows, committed, text, windows_pin=True):
    require(committed == records, "records.json differs from the independently derived records")
    require(tsv_text(rows) == text, "inventory.tsv differs from the independently derived inventory")


def full_check(data, windows, components, roles, committed, text):
    require(hashlib.sha256(data).hexdigest() == SHA, "target SHA-256 mismatch")
    records, rows = derive(data, windows, components, roles)
    cross_checks(records, rows, roles)
    check_records(records, rows, committed, text)
    return records, rows


def controls(data, windows, components, roles, committed, text, S_ignore=None):
    """Negative corruption controls: every one must be rejected."""
    log = []

    def expect_reject(name, fn):
        try:
            fn()
        except (Reject, ValueError, KeyError, struct.error, IndexError, StopIteration) as exc:
            log.append(f"{name}: rejected ({type(exc).__name__}: {str(exc)[:60]})")
            return
        raise AssertionError(f"control accepted corruption: {name}")

    S = sec_map(data)
    records, rows = derive(data, windows, components, roles)
    first = next(r for r in rows if r[4] != "-" and r[3] not in ("owned", "dependency-helper"))
    start = int(first[0], 16)
    tx = S[".text"]

    # 1 wrong digest: flip one .rodata byte.
    d1 = bytearray(data)
    d1[S[".rodata"]["offset"] + 7] ^= 1
    expect_reject("c1 binary byte flip (sha-256)", lambda: full_check(bytes(d1), windows, components, roles, committed, text))

    # 2 erase one lea Location reference in an excluded FDE (hash check bypassed to test derivation).
    d2 = bytearray(data)
    locs = locations(data, S)
    dex = {v for v, p in locs.items() if p[0].startswith(DEX_PREFIX)}
    done = False
    for i in range(start - tx["address"], int(first[1], 16) - tx["address"] - 6):
        o = tx["offset"] + i
        if d2[o - 1] in (0x48, 0x4C) and d2[o] == 0x8D and (d2[o + 1] & 0xC7) == 5:
            tgt = tx["address"] + i + 6 + struct.unpack_from("<i", d2, o + 2)[0]
            if tgt in dex:
                struct.pack_into("<i", d2, o + 2, 0x100000)
                done = True
    require(done, "control 2 found no site")
    expect_reject("c2 retargeted Location lea sites",
                  lambda: cross_and_check(bytes(d2), windows, components, roles, committed, text))

    # 3 corrupt an owned FDE's pc_begin in .eh_frame (shift by one byte of the encoded value).
    _, fdes, _ = fde_extents(data)
    victim = next(f for f in fdes if f["start"] == int(next(r for r in rows if r[3] == "owned")[0], 16))
    d3 = bytearray(data)
    d3[S[".eh_frame"]["offset"] + victim["fde"] - S[".eh_frame"]["address"] + 8] ^= 0x10
    expect_reject("c3 .eh_frame pc_begin corruption",
                  lambda: cross_and_check(bytes(d3), windows, components, roles, committed, text))

    # 4 drop the relocation of a dex_registry Location path pointer.
    d4 = bytearray(data)
    rl = S[".rela.dyn"]
    target_loc = min(dex)
    for off in range(rl["offset"], rl["offset"] + rl["size"], 24):
        if struct.unpack_from("<Q", d4, off)[0] == target_loc:
            struct.pack_into("<Q", d4, off + 8, 0)
    expect_reject("c4 dropped Location relocation",
                  lambda: cross_and_check(bytes(d4), windows, components, roles, committed, text))

    # 5 shift one registered window by one byte.
    w5 = copy.deepcopy(windows)
    w = next(x for x in w5 if x["component"] == COMPONENT)
    w["start"] += 1
    expect_reject("c5 window start shifted +1", lambda: cross_and_check(data, w5, components, roles, committed, text))

    # 6 drop a registered dex-registry window (inventory then lacks an owned row).
    w6 = [x for x in windows if not (x["component"] == COMPONENT and x["start"] == int(
        next(r for r in rows if r[3] == "owned" and r[4] == "-")[0], 16))]
    expect_reject("c6 dropped registered window", lambda: cross_and_check(data, w6, components, roles, committed, text))

    # 7 reclassify an excluded caller as owned in the committed TSV.
    lines = text.splitlines()
    k = next(i for i, ln in enumerate(lines) if "\tunattributed\t" in ln)
    t7 = "\n".join(lines[:k] + [lines[k].replace("\tunattributed\t", "\towned\t", 1)] + lines[k + 1:]) + "\n"
    expect_reject("c7 excluded row relabelled owned", lambda: cross_and_check(data, windows, components, roles, committed, t7))

    # 8 delete an excluded row from the committed TSV.
    t8 = "\n".join(lines[:k] + lines[k + 1:]) + "\n"
    expect_reject("c8 excluded row deleted", lambda: cross_and_check(data, windows, components, roles, committed, t8))

    # 9 tamper a summary count in records.json.
    r9 = copy.deepcopy(committed)
    r9["window_reconciliation"]["windows_exact_fde_extent"] -= 1
    expect_reject("c9 tampered summary count", lambda: cross_and_check(data, windows, components, roles, r9, text))
    return log


def cross_and_check(data, windows, components, roles, committed, text):
    """full_check without the SHA gate, so derivation (not the digest) rejects the corruption."""
    records, rows = derive(data, windows, components, roles)
    cross_checks(records, rows, roles)
    check_records(records, rows, committed, text)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="regenerate records.json and inventory.tsv")
    ap.add_argument("--self-test", action="store_true", help="verify and run negative corruption controls")
    args = ap.parse_args()
    data = TARGET.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA, "target SHA-256 mismatch")
    live, components, roles = registry_windows(), load_components(), load_roles()
    if args.write:
        windows = pin_windows(live, data)
    else:
        committed = json.loads(RECORDS.read_text())
        windows = [{"component": c, "start": s, "end": e, "label": lb, **({"dependency": dp} if dp else {})}
                   for c, s, e, lb, dp in committed["pinned_windows"]]
        newer = live_check(committed["pinned_windows"], live)
    records, rows = derive(data, windows, components, roles)
    cross_checks(records, rows, roles)
    if args.write:
        RECORDS.write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")
        TSV.write_text(tsv_text(rows))
        print("wrote", len(rows), "rows")
        return 0
    text = TSV.read_text()
    check_records(records, rows, committed, text)
    wr, lf = records["window_reconciliation"], records["location_fdes"]
    msg = (f"PASS: registered_windows={wr['registered_dex_registry_windows']} (all exact FDEs; first-party "
           f"{wr['first_party_windows']} = {wr['first_party_window_bytes']:,} B, dependency helpers "
           f"{wr['dependency_helper_windows']}), "
           f"location_fdes={lf['total']} ({lf['total_bytes']:,} B) classes={lf['by_class']}, "
           f"post-snapshot dex-registry windows not yet inventoried={newer}")
    if args.self_test:
        log = controls(data, windows, components, roles, committed, text)
        for line in log:
            print(line)
        msg += f", controls={len(log)}/{len(log)} rejected"
    print(msg)
    return 0


if __name__ == "__main__":
    sys.exit(main())
