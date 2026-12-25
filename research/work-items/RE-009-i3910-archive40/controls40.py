"""Exercise the disjoint selector, input and placement checks on deliberate counterexamples."""
from collections import Counter
from contextlib import contextmanager
import copy
import struct

from common40 import ARCHIVE, ENTRIES, check_form, require, same
from replay import verify as audit
import json40
import rmp40
import solve40


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return 1
    raise ValueError("control accepted")


@contextmanager
def change(v, addr, offset, section=".text", dest=None):
    # Alter only a private, redacted copy. Discard decoded instructions at this witness.
    p = v.pos(addr+offset, section)
    size = 1 if dest is None else 4
    old = v.data[p:p+size]
    new = bytes([old[0] ^ 1]) if dest is None else struct.pack("<i", dest-addr-offset-4)
    require(old != new and addr not in ENTRIES, "test must alter a disjoint witness")
    v.instructions.pop(addr, None)
    try:
        v.data[p:p+size] = new
        yield
    finally:
        v.data[p:p+size] = old
        v.instructions.pop(addr, None)


def bit_tests(raw):
    bad = bytearray(raw)
    count = 0
    for i in range(len(raw)):
        bad[i] ^= 1
        count += reject(same, raw, bad)
        bad[i] ^= 1
    return count


def witnesses(v, peers, forms, result):
    counts = Counter()
    j = result["json"]
    for details in j["roles"]:
        for offset, _, _, _ in details.get("methods", []):
            p = int(details["address"], 16)+offset
            original = v.dynamic
            try:
                v.dynamic = {**original, p: original[p]+1}
                counts["vtable_method"] += reject(json40.predict, v, forms, peers)
            finally:
                v.dynamic = original
    with change(v, int(j["detector"], 16), 0x654, dest=int(j["cache_slot"], 16)+8):
        counts["cpu_detector"] += reject(json40.predict, v, forms, peers)
    # Alternative is a genuine equal-shape reserve used at LF, not a random invalid pointer.
    for role in j["roles"]:
        if role.get("length") != 142:
            continue
        alt = {int(addr, 16) for _, _, addr, _ in role["witnesses"]}-{int(role["address"], 16)}
        other, = alt
        for name, off, _, used in role["witnesses"]:
            if used:
                with change(v, int(j["peers"][name], 16), int(off, 16), dest=other):
                    counts["reserve_redirect"] += reject(json40.predict, v, forms, peers)
    for addr, offset in (("slot", 0xc3), ("contract", 0x163), ("hex", 0x8a),
                         ("nonce", 0xca), ("nonce", 0xd1), ("nonce", 0x58)):
        with change(v, int(j["peers"][addr], 16), offset):
            counts["json_peer_operand"] += reject(json40.predict, v, forms, peers)

    models = rmp40.bindings(forms[ARCHIVE])
    seen, sink, links = rmp40.string_witnesses(v, peers)
    for roles in links.values():
        for name, offsets in roles.items():
            for offset in offsets:
                with change(v, seen[name], offset):
                    counts["rmp_sink_call"] += reject(rmp40.string_witnesses, v, peers)
    for name, a in sink.items():
        if name.startswith("key."):
            with change(v, a, 0, ".rodata"):
                counts["rmp_key"] += reject(rmp40.string_witnesses, v, peers)

    w, _ = rmp40.find_writers(v, sink)
    vectors, _ = rmp40.collect(v, w, sink["array"])
    for label, root in w.items():
        if label == "block":
            # A real array-length writer cannot stand in for the Reth115 map.
            idx, = [off for off, to in v.direct(root) if to == sink["map"]]
            with change(v, root, idx, dest=sink["array"]):
                counts["block_wrong_marker"] += reject(rmp40.find_writers, v, sink)
            continue
        other = w["receipts" if label == "system_txs" else "system_txs"]
        for off, to in v.direct(vectors[label]):
            if to == root:
                with change(v, vectors[label], off, dest=other):
                    counts["sequence_wrong_type"] += reject(rmp40.collect, v, w, sink["array"])

    r = result["rmp"]
    inner = int(r["maps"]["chain"][-1], 16)
    for offset, to in v.direct(inner):
        if to in (seen["input"], seen["result"]):
            other = seen["input"] if to == seen["result"] else seen["result"]
            with change(v, inner, offset, dest=other):
                counts["precompile_wrong_type"] += reject(rmp40.maps, v, models["maps"], seen, sink["array"])
    for role in ("some", "none"):
        actual = int(r["roles"][role], 16)
        for alternative in v.code(models[role]):
            if alternative == actual:
                continue
            if role == "some":
                root = w["system_txs"]
                off, = [o for o, d in v.direct(root) if d == actual]
                dest = alternative
            else:
                root = actual
                off, dest = v.direct(alternative)[0]
            with change(v, root, off, dest=dest):
                counts["option_other_copy"] += reject(rmp40.options, v, models, sink, w["system_txs"])
    return counts


def controls(target, v, forms, peers, rows, result, pieces, placed):
    counts = witnesses(v, peers, forms, result)
    for r, row in zip(result["windows"], rows, strict=True):
        a = int(r["start"], 16)
        model = forms[a]
        counts["held_read"] += reject(v.read, a, 1)
        counts["overlap"] += reject(v.read, a-1, 2)
        fields = [(f["offset"], int(f["address"], 16), f["role"]) for f in r["fields"]]
        counts["omitted"] += reject(solve40.link, a, model, fields[1:])
        counts["duplicated"] += reject(solve40.link, a, model, fields+[fields[-1]])
        for i, (off, s, role) in enumerate(fields):
            wrong = fields.copy()
            wrong[i] = off, s+1, role
            raw, _ = solve40.link(a, model, wrong)
            counts["shifted_binding"] += reject(same, raw, target.elf.body(a, model["size"]))
            for key, val in (("kind", 1), ("offset", off+1), ("addend", 0)):
                bad = copy.deepcopy(model)
                bad["fields"][i][key] = val
                counts["compiler_"+key] += reject(check_form, bad)
            bad = copy.deepcopy(row)
            bad["fields"][i]["to"] = hex(int(bad["fields"][i]["to"], 16)+1)
            counts["audit_destination"] += reject(audit.check, target, bad)
            if row["fields"][i]["class"] in ("other", "cell"):
                bad = copy.deepcopy(row)
                bad["fields"][i]["class"] = "code"
                counts["inflated_reference"] += reject(audit.check, target, bad)
    counts["text_bit"] = bit_tests(placed)
    counts["unwind_bit"] = sum(bit_tests(raw) for raw in pieces.values())
    counts["compiled_receiptz"] = 1  # tested from the historical second build in verify40.history
    same(solve40.solve(v, forms, peers, result["frames"]), (placed, result), "restored view")
    return dict(sorted(counts.items()))
