# SPDX-License-Identifier: MIT
"""Generate both comparison tables, including unresolved references."""
from collections import Counter
from io import StringIO
import csv

from links import Probe, formatter, need, positions, refused

# The first column of direct.tsv is essential. The two probe graphs have
# separate definitions, even where both probes reference the same #115 VA.
ROLES = {
    0x1457050: "anyhow Error Display",
    0x4e3db10: "served request record stub",
    0x4e3fb80: "read failure record stub",
    0x5860970: "request decoder stub",
    0x5860bb0: "event decoder stub",
    0x58616b0: "reply encoder stub",
    0x5963c70: "Tokio broadcast notification",
    0x5a4fa00: "reply drop",
    0x5a50650: "stream drop",
    0x5a59590: "write_body future drop",
    0x5a5dbc0: "reply decision stub",
    0x5a8e5b0: "shared slot allocation release",
    0x5aaa0c0: "client block error Display",
    0x5ab4390: "read_bytes poll",
    0x5ab5b50: "decode failure stub",
    0x5ab6ce0: "write_timed poll",
    0x5bb59d0: "parking_lot slow lock",
    0x5ce94c0: "Tokio timeout delay",
}
RPC = (0x5aaa0c0, 0x53d57b0, 0x5a4fa00, 0x5b4c550, 0x5a50650, 0x5a59590, 0x5ab6ce0)
NV = (0x5a8e5b0, 0x5a81590, 0x5a52890, 0x5a8b3e0, 0x5a8d7c0)
GAINS = {
    "gossip-rpc": {0x5a4fa00, 0x5a50650, 0x5a59590, 0x5aaa0c0, 0x5ab6ce0},
    "nv-reader": {0x5a8e5b0},
}
HEADER = ["probe", "target", "sites", "target_length"]
BODY = ["length", "raw", "fixed_equal", "fixed", "unwind"]


def tsv(rows):
    buf = StringIO()
    csv.writer(buf, delimiter="\t", lineterminator="\n").writerows(rows)
    return buf.getvalue().encode()


def check_code(have, want, offsets):
    need(all(have[i] == want[i] for i in offsets), "changed instruction")


def controls(probe, gains):
    count = 0
    for va in sorted(gains):
        addr = probe.nodes[va]
        length = probe.target.frame(va)["range"]
        have = bytearray(probe.elf.read(addr, length))
        want = probe.native.read(va, length)
        offsets = positions(length, probe.fields(addr, length))
        check_code(have, want, offsets)
        for i in offsets:
            have[i] ^= 1
            refused(check_code, have, want, offsets)
            have[i] ^= 1
            count += 1
    # Leave the linked displacement in place and substitute a real compiler
    # relocation. Use two same-length log writers in the first graph.
    if probe.v.CRATE == "gossip-rpc":
        a, b = "task+2454", "task+3201"
    else:
        a, b = "reader+2298", "reader+457"
    at, other = probe.at[a], probe.at[b]
    first, second = probe.refs[at], probe.refs[other]
    need(first[0] == second[0] and first != second, "control must change the relocation")
    try:
        probe.refs[at], probe.refs[other] = second, first
        refused(probe.local, at)
        refused(probe.local, other)
    finally:
        probe.refs[at], probe.refs[other] = first, second
    print(f"{count} fixed byte changes and exchanged {a} / {b} reference rejected")


def compare(v, pair, target, native, direct, nested):
    baseline, model = [Probe(v, elf, target, native) for elf in pair]
    before, after = baseline.direct(True), model.direct(False)
    name = v.CRATE
    need(baseline.sites == model.sites and baseline.outside == model.outside, "different parent links")
    need(before.keys() == after.keys(), "different parent targets")
    hits = {va for va in before if before[va].matched}
    now = {va for va in after if after[va].matched}
    need(hits <= now and now - hits == GAINS[name], "direct match set drift")
    for va in sorted(before):
        m, n = before[va], after[va]
        need(m.matched or va in ROLES, "unclassified difference")
        if va in GAINS[name]:
            need(n.unwind == "equal", f"unwind {va:x}")
        direct.append([name, f"{va:x}", ",".join(model.sites[va]), m.extent,
                       *m.row(), *n.row(), ROLES.get(va, "-")])
    print(name, len(before), "pairs", sum(map(len, model.sites.values())), "references",
          sum(map(len, model.outside.values())), "external allocator references")
    print(len(hits), "->", len(now), "equal outside fields")
    print("gains", sum(after[x].extent for x in GAINS[name]), "bytes",
          sum(after[x].raw for x in GAINS[name]), "raw",
          sum(after[x].fixed for x in GAINS[name]), "fixed")
    controls(model, GAINS[name])
    extra = Counter()
    for va in RPC if name == "gossip-rpc" else NV:
        extra.update(model.children(va))
    for va in sorted(extra):
        result = model.measure(model.nodes[va], va)
        refs = model.sites[va][-extra[va]:]
        nested.append([name, f"{va:x}", ",".join(refs), result.extent, *result.row()])
    if name == "gossip-rpc":
        formatter(model)
        must = {0x53d57b0, 0x1689420, 0x1680500, 0x5b4c550, 0x5a8b3e0}
    else:
        must = {0x5a52890, 0x5a8d7c0, 0x5a8b3e0, 0x5a8e7c0}
        need(model.sites[0x5a52890] == ["5a8e5b0+404", "5a81590+169"], "wrong unwind paths")
    for va in must:
        need(va in extra, f"missing child {va:x}")
        body = model.measure(model.nodes[va], va)
        need(body.matched and body.unwind == "equal", f"child mismatch {va:x}")
    print(len(extra), "nested pairs", sum(extra.values()), "references")


def tables(pairs, target, native):
    direct = [HEADER + ["old_" + c for c in BODY] + BODY + ["role_if_previously_different"]]
    nested = [HEADER + BODY]
    for v, pair in pairs:
        compare(v, pair, target, native, direct, nested)
    return tsv(direct), tsv(nested)
