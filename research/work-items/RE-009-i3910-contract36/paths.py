"""Conditional effects of ordinary returns, checked on actual CFG edges."""
from witness import ACCOUNT, INSTALL, STORE, UPDATE, flow, require

SITES = {
    ACCOUNT: {0x1bd: "pin", 0x217: "update", 0x2bb: "put", 0x2db: "erase", 0x309: "clear"},
    INSTALL: {0x1d2: "compare", 0x27f: "build", 0x2d8: "update", 0x392: "put",
              0x446: "name", 0x518: "symbol", 0x5a8: "decimals"},
    UPDATE: {0x98: "compare", 0xb3: "old", 0x1b2: "new", 0x280: "store"},
    STORE: {0x350: "journal", 0x3de: "plain", 0x4fd: "named", 0x536: "batch_put"},
}


def observed(g, taken, trace):
    """Check all reachable normal returns. Assumed branch outcomes are part of the record."""
    a = g.start
    constraints = {}
    for offset, yes in taken.items():
        i = g.ins[a + offset]
        require(i.mnemonic.startswith("j") and i.mnemonic != "jmp", "conditional edge")
        edge = i.operands[0].imm if yes else i.address + i.size
        require(edge in g.succ[i.address], "missing chosen edge")
        constraints[i.address] = edge
    todo, seen, results = [(a, ())], set(), set()
    while todo:
        pc, effects = todo.pop()
        if (pc, effects) in seen:
            continue
        seen.add((pc, effects))
        if pc - a in SITES[a]:
            require(g.ins[pc].mnemonic == "call" and len(effects) < len(SITES[a]), "invalid effect")
            effects += (SITES[a][pc - a],)
        if g.ins[pc].mnemonic == "ret":
            results.add(effects)
        for dst in g.succ[pc]:
            if (pc, dst) not in g.exceptional and constraints.get(pc, dst) == dst:
                todo.append((dst, effects))
    require(results == {tuple(trace.split())}, f"{a:#x} ordinary returns {results}")
    return dict(fde=hex(a), effects=trace.split(),
                choices={hex(k): hex(v) for k, v in constraints.items() if any(pc == k for pc, _ in seen)})


def traced(b):
    rows = {}
    a = flow(b, ACCOUNT)
    for name, incoming, effects in (
        ("missing-code", {0x3c: True, 0x16f: True}, ""),
        ("zero-prefix", {0x3c: False, 0x4c: True, 0x16f: True}, ""),
        ("pinned-row", {0x3c: False, 0x4c: False, 0x16f: False, 0x1cd: False, 0x1d5: False}, "pin"),
        ("missing-row", {0x3c: False, 0x4c: False, 0x16f: False, 0x1cd: False, 0x1d5: True}, "pin update"),
        ("pin-error", {0x3c: False, 0x4c: False, 0x16f: False, 0x1cd: True}, "pin update"),
    ):
        rows[name] = observed(a, {**incoming, 0x27f: True}, (effects + " put").strip())
    for name, code_hash, effects in (("normalized-empty", True, "erase clear"), ("retained-key", False, "put")):
        rows[name] = observed(a, {0x3c: False, 0x4c: True, 0x16f: True, 0x27f: False,
                                  0x285: False, 0x2b0: code_hash}, effects)
    p = flow(b, INSTALL)
    for name, row, expected in (
        ("identical", {0x1a6: False, 0x1c7: False, 0x256: False}, "compare"),
        ("stale-key", {0x1a6: False, 0x1c7: False, 0x256: True}, "compare build update put"),
        ("wrong-bytes", {0x1a6: False, 0x1c7: False, 0x256: True}, "compare build update put"),
        ("wrong-size", {0x1a6: False, 0x1c7: True, 0x256: True}, "build update put"),
        ("missing", {0x1a6: True}, "build update put"),
    ):
        for whype in (True, False):
            trace = expected + (" name symbol decimals" if whype and "put" in expected else "")
            rows[("wrapped-" if whype else "other-") + name] = observed(
                p, {0x19c: False, **row, 0x37e: False, 0x3bf: not whype,
                    0x439: False, 0x50b: False, 0x59b: False}, trace)
    u = flow(b, UPDATE)
    for name, edges, trace in (
        ("tag5-equal-prefix", {0x4a: False, 0x58: False, 0x8d: False, 0xa0: True}, "compare"),
        ("tag5-other-bytes", {0x4a: False, 0x58: False, 0x8d: False, 0xa0: False}, "compare old new store"),
        ("tag5-other-size", {0x4a: False, 0x58: False, 0x8d: True}, "old new store"),
        ("tag5-none", {0x4a: False, 0x58: True}, "new store"),
        ("other-tag", {0x4a: True}, "new store"),
    ):
        rows[name] = observed(u, edges, trace)
    w = flow(b, STORE)
    rows["null-reference"] = observed(w, {0x31: True}, "")
    for version in (22, 23, 24, 25, 26, 27, 28, 29, 55):
        named = version % 32 in (23, 26, 27, 28)
        for enabled in (True, False):
            flags = {0x31: False, 0x319: not enabled, 0x392: version >= 23, 0x4b1: not named}
            trace = ("journal " if enabled else "") + ("named" if named else "plain") + " batch_put"
            rows[f"mode-{version}-journal-{int(enabled)}"] = observed(w, flags, trace)
    return rows
