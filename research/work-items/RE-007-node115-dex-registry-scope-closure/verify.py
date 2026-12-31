#!/usr/bin/env python3
"""Function scope of dex-registry: owned windows, open registry candidates and their unregistered callee closure.

verify.py            derive again and compare with scope.json
verify.py --write    replace scope.json
"""
import importlib.util, json, re, sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ITEMS = HERE.parent


def load(name, packet):
    spec = importlib.util.spec_from_file_location(name, ITEMS / packet / "verify.py")
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, ["verify.py"]
    spec.loader.exec_module(mod)
    sys.argv = argv
    return mod


LEDGER = load("ledger", "RE-007-node115-dex-registry-state-index-ledger")
NAMES = load("names", "RE-007-node115-dex-registry-decode9-attribution")
sys.path.append(str(ITEMS / "RE-001-node115-function-owners"))
from moved import restore  # noqa: E402
NODE, END, CS = LEDGER.NODE, LEDGER.END, LEDGER.CS

# The one registry operation left by the state-index ledger.
OPERATION = 0x4527670
# Unregistered codecs whose bodies hold registry record field names (lead scan, dex-registry-shared.md).
CODECS = (0x1c31270, 0x4ae7bd0, 0x3fac2d0, 0x1e14ba0, 0x3ffbbf0, 0x44f6f40, 0x44fc220, 0x449f3b0,
          )
# Rejected from the earlier scan: one 347-byte shape whose strings are clearinghouse fields
# (users_with_positions, check_all_users_for_liquidatable); they hold no registry field name.
REJECTED = (0x27458f0, 0x2745a50, 0x44589e0, 0x4458b40, 0x5ae8f50)


def strings(start):
    out = []
    for i in CS.disasm(NODE[LEDGER.offset(start):LEDGER.offset(start) + END[start] - start], start):
        for o in i.operands:
            if o.type in (LEDGER.MEM,) and o.mem.base in (LEDGER.x86.X86_REG_RIP,):
                off = LEDGER.offset(i.address + i.size + o.mem.disp)
                m = re.match(rb"[ -~]{6,48}", NODE[off:off + 48]) if off else None
                if m and m.group().decode() not in out:
                    out.append(m.group().decode())
    return out[:4]


def names(start):
    return sorted(NAMES.names_in(NODE[LEDGER.offset(start):LEDGER.offset(start) + END[start] - start], start,
                                 NAMES.EVERY))


def derive(callers, reg):
    callees = {}
    for d, cs in callers.items():
        for c in cs:
            if c is not None and c != d:
                callees.setdefault(c, set()).add(d)
    owned = sorted(s for s, w in reg.items() if w["component"] in ("dex-registry",) and not w.get("dependency"))
    helpers = sorted(s for s, w in reg.items() if w["component"] in ("dex-registry",) and w.get("dependency"))
    # Keep all pinned candidates for field verification, but count each root once.
    for s in (OPERATION, *CODECS):
        assert s in END and (s not in reg or (s in owned and reg[s]["end"] == END[s])), hex(s)
    operation = [] if OPERATION in reg else [OPERATION]
    remaining = [s for s in CODECS if s not in reg]
    codecs = [dict(start=s, end=END[s], names=names(s)) for s in CODECS]
    assert all(c["names"] for c in codecs), "a codec holds no registry field name"
    assert not any(names(s) for s in REJECTED), "a rejected function holds a registry field name"
    root = set(owned).union(operation, remaining)
    rows, seen, level, frontier = [], set(), 0, sorted(root)
    while frontier:
        nxt = []
        for f in frontier:
            for c in sorted(callees.get(f, ())):
                if c in root or c in seen or c in reg or c not in END:
                    continue
                seen.add(c)
                rows.append(dict(start=c, end=END[c], level=level, callers=sorted(callers[c] - {None, c})))
        for r in rows:
            if r["level"] == level:
                r["registry_only"] = set(r["callers"]) <= root | seen
                if r["registry_only"]:
                    nxt.append(r["start"])
        frontier, level = sorted(nxt), level + 1
    for r in rows:
        r["names"], r["strings"] = names(r["start"]), strings(r["start"])
    size = lambda xs: sum(END[s] - s for s in xs)
    only = [r["start"] for r in rows if r["registry_only"]]
    summary = dict(owned=[len(owned), size(owned)], dependency_helpers=[len(helpers), size(helpers)],
                   operation=[len(operation), size(operation)], codecs=[len(remaining), size(remaining)],
                   closure=[len(rows), size(r["start"] for r in rows)], closure_registry_only=[len(only), size(only)],
                   lower_bound=len(root), upper_bound=len(root) + len(only))
    return dict(target_sha256=LEDGER.SHA, summary=summary, owned=owned, operation=OPERATION, codecs=codecs,
                rejected=[dict(start=s, end=END[s], strings=strings(s)) for s in REJECTED],
                closure=rows)


# Copies of 0x44f7850 whose only caller is a Spot TokenInfo serializer: start -> (caller, key address, target body).
TOKEN_INFO = {
    0x5ab0840: (0x5a28c40, 0x93a33b, "b33e1e0a17718eba215f84c656b27311946e23972a2b5599becc983cf3d1ad4c"),
    0x3d30bc0: (0x3c44290, 0x7b99f0, "1ffaff08b8e1df9cf805e59209188638ae2dff0f2d4b62b95bfe8090d1e58cfb"),
}


def token_info_transfer(reg, callers, a=0x5ab0840):
    # RE-010-dex-token-owner: TokenInfo +0x118 has a distinct 26-byte key.
    parent, key, body = TOKEN_INFO[a]
    w = reg.get(a, {})
    return (w.get("component") == "assets" and not w.get("dependency")
            and w.get("end") == END[a] == a + 145
            and w.get("target_body_sha256") == body
            and parent in callers.get(a, ()) and reg.get(parent, {}).get("component") == "assets"
            and NODE[LEDGER.offset(key):LEDGER.offset(key)+26] == b"deployer_trading_fee_share")


def main():
    callers, _ = LEDGER.scan()
    reg = {w["start"]: w for w in LEDGER.byte_progress.load_registry(LEDGER.ROOT)["windows"] if w["target"] == "node115"}
    doc = derive(callers, reg)
    s = doc["summary"]
    for k, v in s.items():
        print(k, v)
    path = HERE / "scope.json"
    text = json.dumps(doc, indent=1, sort_keys=True) + "\n"
    if "--write" in sys.argv:
        path.write_text(text)
        print("wrote scope.json")
        return 0
    old = json.loads(path.read_text())
    live = {r["start"]: r for r in doc["closure"]}
    bad = []
    if old["target_sha256"] != doc["target_sha256"] or old["operation"] != doc["operation"]:
        bad.append("target or operation")
    if old["codecs"] != doc["codecs"] or old["rejected"] != doc["rejected"]:
        bad.append("codec names or rejected strings")
    withdrawn = set(old["owned"]) - set(doc["owned"])
    # Debug bodies transferred to action-wire in e78dd1f76b must still cover their FDEs.
    for a in (0x292dbd0, 0x46976d0, 0x53d5ef0):
        w = reg.get(a, {})
        if w.get("component") == "action-wire" and not w.get("dependency") and w["end"] == END[a]:
            withdrawn.discard(a)
    # serde_core (T0, T1)::serialize copies attributed to vendored-crates in a9461e383c.
    for a in (0x228a860, 0x2290380, 0x41c1df0, 0x41c33f0, 0x5315a00, 0x531a7a0):
        w = reg.get(a, {})
        if (w.get("component") == "dex-registry" and w.get("dependency") == "vendored-crates"
                and w["end"] == END[a] == a + 453):
            withdrawn.discard(a)
    for a in TOKEN_INFO:
        if token_info_transfer(reg, callers, a):
            withdrawn.discard(a)
    # Windows transferred to vaults, exchange and node-runtime/rust-core must still cover their full FDEs.
    for a, (comp, dep) in {
        0x2bef4a0: ("vaults", None),
        0x53638e0: ("exchange", None),
        0x543c4f0: ("node-runtime", "rust-core"),
        0x54cb650: ("vaults", None),
        0x54cb960: ("vaults", None),
    }.items():
        w = reg.get(a, {})
        if w.get("component") == comp and w.get("dependency") == dep and w["end"] == END[a]:
            withdrawn.discard(a)
    # Later owner packets (outcome-owners, subdeployer-owners, deployerstate-owner) moved outcome windows to
    # action-wire, exchange and info-api and recorded each move in RE-001 moved-windows.tsv. restore() undoes
    # only those recorded moves; the window must still be registered over the whole FDE.
    before = {w["start"]: w for w in restore(list(reg.values()))}
    for a in sorted(withdrawn):
        w = before.get(a, {})
        if w.get("component") == "dex-registry" and not w.get("dependency") and w["end"] == END[a]:
            withdrawn.discard(a)
    if withdrawn:
        bad.append("owned windows withdrawn: %s" % sorted(map(hex, withdrawn))[:8])
    # A callee reached only through a moved window is still derived under the owners before the move.
    for r in derive(callers, before)["closure"]:
        live.setdefault(r["start"], r)
    for r in old["closure"]:
        if r["start"] in live:
            mine = {k: v for k, v in live[r["start"]].items() if k not in ("callers", "registry_only", "level")}
            if mine != {k: v for k, v in r.items() if k not in ("callers", "registry_only", "level")}:
                bad.append("closure row %s" % hex(r["start"]))
        elif r["start"] not in reg:
            # Registered parents stop traversal. Check the original children
            # against their full caller sets, including the TWAP paths in 6d22a9c063.
            a = r["start"]
            parent, owner = {
                0x2369600: (0x2d2e980, "assets"), 0x2d32af0: (0x2d2e980, "assets"),
                0x5a17dd0: (0x5a10db0, "orderbook"), 0x5a18190: (0x5a110a0, "orderbook"),
                0x5a18550: (0x5a11390, "orderbook"), 0x5a18840: (0x5a11680, "orderbook"),
                0x3d9b0c0: (0x3bcb6c0, "foundation"), 0x22b45c0: (0x2375e90, "dex-registry/rust-alloc"),
            }.get(a, (None, None))
            w = reg.get(parent, {})
            if not (parent is not None and "/".join(filter(None, (w.get("component"), w.get("dependency")))) == owner
                    and w["end"] == END[parent] and parent in callers[a]
                    and sorted(callers[a] - {None, a}) == r["callers"]
                    and (END[a], names(a), strings(a)) == (r["end"], r["names"], r["strings"])):
                bad.append("closure row %s neither derived nor registered" % hex(a))
    gone = sum(r["start"] in reg for r in old["closure"])
    print("pinned: owned %d, closure %d; since pinning: owned +%d, closure rows now registered %d, new closure rows %d"
          % (len(old["owned"]), len(old["closure"]), len(set(doc["owned"]) - set(old["owned"])), gone,
             len({r["start"] for r in doc["closure"]} - {r["start"] for r in old["closure"]})))
    if bad:
        print("FAIL", bad)
        return 1
    print("PASS: scope.json reproduces against the live registry")
    return 0


if __name__ == "__main__":
    sys.exit(main())
