"""Challenge independent witnesses before unblinding, then compare alternatives."""
from copy import deepcopy

from dispatch import dispatch, serializer
from outside import View, STARTS, check
from predict import consensus, exterior, link


def equal(x, y):
    check(x == y, "inequality")


def reject(fn, what):
    try:
        fn()
    except (ValueError, KeyError):
        return
    raise ValueError("accepted "+what)


def challenge(objects, result):
    v = View(0xaa, objects)
    hidden = 0
    for sec, address, n in v.omit:
        for pos in (int(address, 16), int(address, 16)+n-1):
            reject(lambda: v.at(pos, 1, sec), "hidden read")
            hidden += 1
    peers = exterior(v, objects)
    equal(consensus(peers), result["bindings"])
    altered = 0
    text = v.parts[".text"]
    for peer in peers:
        for off in peer["offsets"]:
            j = peer["pc"]+off-v.base[".text"]
            text[j] ^= 1
            reject(lambda: consensus(exterior(v, objects)), "misdirected outside field")
            text[j] ^= 1
            altered += 1
    for item in result["dispatch"]["rows"]:
        pos = item["load"]-v.base[".text"]+len(bytes.fromhex(item["raw"]))-4
        text[pos] ^= 1
        reject(lambda: serializer(v, item["offset"]), "changed state offset")
        text[pos] ^= 1
    seen = set()
    for item in result["dispatch"]["rows"]:
        ptr = item["table"]+24
        if ptr in seen:
            continue
        original = v.dyn[ptr]
        v.dyn[ptr] = next(p for p in STARTS if p != original)
        reject(lambda: dispatch(v), "substituted vtable")
        v.dyn[ptr] = original
        seen.add(ptr)
    # Size, alignment and constructor do not distinguish f64 and word.
    # Swapping *all* +24 entries is internally consistent but predicts
    # the wrong pair of programs. Keep it for the post-prediction test.
    change = {"word": "double", "double": "word", "byte": "byte"}
    names = {p: result["plans"][hex(p)]["role"] for p in STARTS}
    inv = {role: pc for pc, role in names.items()}
    for ptr in seen:
        v.dyn[ptr] = inv[change[names[v.dyn[ptr]]]]
    mapped, _ = dispatch(v)
    equal(mapped, {p: change[n] for p, n in names.items()})
    return dict(boundary_reads=hidden, corrupted_peer_fields=altered, invalid_serializer_offsets=9,
                wrong_vtable_slots=len(seen), swapped_roles={hex(p): name for p, name in mapped.items()})


def alternatives(result, plan, obj, code):
    addresses = [x["to"] for x in plan["fields"]]
    changed = []
    for candidate in result["error_choices"]:
        if candidate == addresses[4]:
            continue
        targets = list(addresses)
        targets[4:6] = [candidate, candidate]
        trial = link(obj, plan["start"], targets)
        reject(lambda: equal(code, trial), "alternative Error destructor")
        changed.append([hex(candidate), sum(a == b for a, b in zip(trial, code, strict=True))])
    equal(len(changed), 76)
    for j in range(len(addresses)):
        for d in (-1, 1):
            other = list(addresses)
            other[j] += d
            reject(lambda: equal(link(obj, plan["start"], other), code), "shifted destination")
    return changed


def flips(raw, target, bits):
    equal(raw, target)
    for i in range(len(raw)):
        for index in range(bits):
            broken = bytearray(raw)
            broken[i] ^= 1 << index
            reject(lambda: equal(broken, target), "flipped byte")
    return len(raw)*bits
