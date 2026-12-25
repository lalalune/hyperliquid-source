"""A conditional test for the remaining ambiguous destructor. Roots are still redacted."""
from bisect import bisect_right
from collections import defaultdict
from struct import iter_unpack, unpack_from

from capture import check, sha


def pc_relative(t, destination):
    """All byte alignments for a signed field ending at the next IP, even outside functions."""
    try:
        import numpy as np
    except ImportError:
        np = None
    counts = {}
    for key, s in sorted(t.secs.items()):
        if not (s["flags"] & 2) or s["type"] == 8 or s["size"] < 4:
            continue
        if key in (".eh_frame", ".eh_frame_hdr", ".rela.dyn", ".rela.plt"):
            continue
        length = s["size"]-3
        for i in range(0, length, 524288):
            count = min(length-i, 524288)
            at, ip = s["offset"]+i, s["address"]+i+4
            if np is not None:
                words = np.ndarray((count,), dtype="<i4", buffer=t.data, offset=at, strides=(1,))
                end = np.arange(ip, ip+count, dtype="<i4")
                check(not np.any(words+end == destination), "other PC32 to orphan")
            else:
                check(all(unpack_from("<i", t.data, at+j)[0]+ip+j != destination
                          for j in range(count)), "other PC32 to orphan")
        counts[key] = length
    return counts


def incoming(t, dis, drops):
    """All direct E8/E9 candidates to any compatible destructor, then decode from FDE start."""
    starts = sorted(t.fdes)
    result = defaultdict(list)
    skipped = []
    for name, s in t.secs.items():
        if s["flags"] & 6 != 6 or s["type"] == 8:
            continue
        raw = t.data[s["offset"]:s["offset"]+s["size"]]
        for byte in (b"\xe8", b"\xe9"):
            i = -1
            while True:
                i = raw.find(byte, i+1)
                if i < 0 or i+5 > len(raw):
                    break
                pc = s["address"]+i
                dest = pc+5+unpack_from("<i", raw, i+1)[0]
                if dest not in drops:
                    continue
                a = starts[bisect_right(starts, pc)-1]
                n = t.fdes[a]["end"]-a
                if not a <= pc <= a+n-5 or not any(
                        ip == pc and size == 5 and op in ("call", "jmp")
                        for ip, size, op, args in dis.disasm_lite(t.body(a, n), a)):
                    skipped.append([hex(pc), hex(dest)])
                    continue
                result[dest].append((a, pc))
    return result, skipped


def test(t, dis, drops, siblings, ambiguous):
    sites, skipped = incoming(t, dis, drops)
    [missing] = [a for a in drops if not sites[a]]
    check(missing in ambiguous and len(ambiguous) == 2 and len(drops) == 38,
          "one globally unreferenced compatible destructor")
    census = {hex(a): dict(dying=hex(drops[a]), sha256=sha(t.body(a, 196)),
                           incoming=[[hex(b), hex(pc)] for b, pc in sorted(sites[a])])
              for a in sorted(drops)}
    # Remove each sibling's incoming edges from the whole graph in turn.
    # Exclude the existing orphan. Predict without using the held-out family.
    trials = []
    for a in sorted(siblings):
        hidden = [b for b in sorted(drops) if b != missing and not any(
            src != a for src, pc in sites[b])]
        found = {b for b in drops if any(src == a for src, pc in sites[b])}
        if not found:
            continue
        [actual] = found
        observed = [pc for src, pc in sites[actual] if src == a]
        check(len(observed) == 2 and all(t.body(pc, 1) == b"\xe8" for pc in observed),
              "disjoint twin cleanup calls")
        family = [x for x in sorted(drops) if drops[x] == drops[actual]]
        check(missing not in family, "control independent of ambiguous family")
        check(not hidden or hidden == [actual], "conditional control agreement")
        trials.append(dict(sibling=hex(a), held_out_sites=list(map(hex, sorted(observed))),
                           family=list(map(hex, family)), predicted=list(map(hex, hidden)),
                           observed=hex(actual)))
    check(len(trials) == 22 and sum(bool(row["predicted"]) for row in trials) == 6,
          "six resolved and sixteen abstentions")
    for key in (".rela.dyn", ".rela.plt"):
        s = t.secs[key]
        data = t.data[s["offset"]:s["offset"]+s["size"]]
        check(all(add != missing for at, typ, add in iter_unpack("<QQq", data)),
              "dynamic relocation to orphan")
    check(all(value != missing for name, kind, value in t._symtab(".dynsym", ".dynstr")),
          "exported symbol")
    return missing, dict(destructors=census, skipped=skipped, controls=trials,
                         assumption="Every retained compatible destructor has a direct E8/E9 caller. "
                                    "The clone and scanner use the same iterator for the same tree.",
                         conditional=hex(missing), other_pc32_fields_searched=pc_relative(t, missing))
