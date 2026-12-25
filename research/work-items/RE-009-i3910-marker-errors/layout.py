"""Recover anonymous-name and payload placements from a redacted image."""
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from functools import lru_cache

import numpy as np

from compiler import PIN, datum, digest, i32, one, require
from image import RMP, WINDOWS, apply, dispatch
from bindings import thunks

NAMES = (82, 378, 403)
LOST = (76, 150, 252)


def hx(vals):
    return [hex(x) for x in sorted(vals)]


def scan(n, wanted):
    """Scan at every byte, then validate direct branches and RIP references.

    Include only destinations encoded by a final signed four-byte displacement.
    A match inside an instruction or outside a disjoint FDE supplies no evidence.
    """
    start, text = n.parts[".text"]
    starts = sorted(n.index)
    targets = np.array(sorted(wanted), dtype=np.int64)
    sites = defaultdict(dict)
    counts = Counter()
    stride = 1 << 18
    for base in range(0, len(text)-3, stride):
        end = min(len(text)-3, base+stride)
        pc = np.arange(start+base, start+end, dtype=np.int64)
        words = np.ndarray((end-base,), dtype="<i4", buffer=text, offset=base, strides=(1,))
        dest = pc + 4 + words
        pos = np.minimum(np.searchsorted(targets, dest), len(targets)-1)
        for j in np.flatnonzero(targets[pos] == dest):
            site, target = int(pc[j]), int(dest[j])
            counts[target] += 1
            index = bisect_right(starts, site)-1
            if index >= 0 and starts[index] not in WINDOWS:
                sites[starts[index]][site] = target
    rows = []
    for p, pending in sorted(sites.items()):
        raw = n.text(p)
        last = max(pending)
        for at, size, name, operands in n.cs.disasm_lite(raw, p):
            key = at+size-4
            if key > last:
                break
            if key not in pending or size < 5:
                continue
            code = raw[at-p:at-p+size]
            if "rip" not in operands and not (code[0] in (0xe8, 0xe9) and name in ("call", "jmp")):
                continue
            require(key + 4 + i32(code, size-4) == pending[key], "terminal displacement")
            rows.append((p, at, pending[key], name, code.hex()))
    return rows, counts


def recover_parents(n):
    """Seven exterior Debug implementations. Control literals are left out."""
    outer, child = PIN["outer"], PIN["rmp"]
    result = defaultdict(list)
    candidates = n.literals(datum(child, 46))
    data = one(x for x in candidates if x % 16 == 0 and n.read(x+16, 4) != b"Zero")
    require(all(n.read(x-12, 32) == b"InvalidInputInvalidDataWriteZero" for x in candidates if x != data),
            "accidental cross-string matches")
    for p in n.matches(outer):
        fields = n.disjoint_fields(outer, p)
        addr = fields[153]
        require(addr == fields[720] and addr in RMP, "two uses per payload")
        require(n.read(fields[46], 20) == dispatch(outer, 46, p, fields[46]), "five-way dispatch")
        require(fields[355] == fields[621] and fields[252] == fields[519], "other payloads")
        for role, off in (("slice_debug", 355), ("string_debug", 252)):
            require(n.text(fields[off]) == apply(PIN[role], fields[off], [n.got(0x1689750)]),
                    "String and slice Debug")
        vtable = fields[499]
        require(vtable == fields[601] == fields[700] and
                n.read(vtable, 48, ".data.rel.ro") == datum(child, 232) and
                [n.ptr(vtable+j) for j in (24, 32, 40)] == [0x1686bd0, 0x1686b70, 0x168aa10], "PadAdapter")
        common = [data, None, fields[121], None, fields[429], vtable, None, fields[741], fields[767]]
        for j in (0, 2, 4, 7, 8):
            lit = datum(child, child["fields"][j][0])
            require(n.read(common[j], len(lit)) == lit, "borrowed punctuation")
        result[addr].append((p, fields[355], fields[252], tuple(common)))
    require(set(result) == set(RMP) and sum(map(len, result.values())) == 7, "all disjoint parents")
    return result


def bracket(rows, display):
    """Use all 19-byte str Display copies. No distances or tuned radii."""
    by_start = defaultdict(set)
    for p, _, dest, mnemonic, _ in rows:
        if dest in display:
            by_start[p].add(dest)
    pcs = sorted(by_start)
    proof = {}

    @lru_cache(None)
    def tags(pc):
        left, right = bisect_left(pcs, pc)-1, bisect_right(pcs, pc)
        require(0 <= left < right < len(pcs), "unbounded role")
        lower, upper = pcs[left], pcs[right]
        require(lower < pc < upper and lower not in WINDOWS and upper not in WINDOWS, "bracket")
        proof[hex(pc)] = [[hex(q), hx(by_start[q])] for q in (lower, upper)]
        return frozenset(by_start[lower] | by_start[upper])

    return tags, proof


def classify(report, groups, markers, helpers, rows, tags):
    sources = defaultdict(set)
    for p, _, dest, _, _ in rows:
        sources[dest].add(p)
    length = len(datum(PIN["rmp"], 76))
    ends = {m: sorted(sources[m+length]) for m in markers}
    require(all(ends.values()), "expected reference at each section boundary")
    by_name = {m: set.intersection(*(set(tags(pc)) for pc in callers)) for m, callers in ends.items()}
    by_io = {h: tags(h) for h in helpers}
    answer = {}
    proof = {}
    for pc in sorted(groups):
        parents = groups[pc]
        callers = [x[0] for x in parents]
        siblings = {x[j] for x in parents for j in (1, 2)}
        require(len(siblings) == 2, "two shared Debug users")
        # Each parent alone predicts the same group. Both other payloads are
        # independent checks. A mixed bracket is permitted at the erased child.
        tag = one(set.intersection(*(set(tags(p)) for p in callers)))
        require(all(tags(p) == {tag} for p in callers), "parent bracket consistency")
        require(all(tags(p) == {tag} for p in siblings) and tag in tags(pc), "payload group agreement")
        marker = one(m for m, labels in by_name.items() if tag in labels)
        helper = one(v for v, labels in by_io.items() if tag in labels)
        fields = list(one({x[3] for x in parents}))
        fields[1], fields[3], fields[6] = marker, helper, helper
        answer[pc] = fields
        proof[hex(pc)] = dict(parents=hx(callers), other_payloads=hx(siblings), display=hex(tag),
                              marker=hex(marker), marker_end_users=hx(ends[marker]), helper=hex(helper))
    guessed = [answer[pc][1] for pc in sorted(groups)]
    require(guessed == markers, "disjoint role prediction differs from object order")
    require(len({f[3] for f in answer.values()}) == len(guessed), "helper alias")
    report.update(groups=proof, name_sets={hex(m): hx(v) for m, v in by_name.items()},
                  helper_sets={hex(h): hx(v) for h, v in by_io.items()})
    return answer


def predict(n):
    """One pass. Text of all nine original checkpoint subjects is unavailable."""
    display = set(thunks(n, PIN["str"], 0x167fa70))
    helpers = sorted(thunks(n, PIN["rmp_io"], 0x5ca7ea0))
    marker = datum(PIN["rmp"], 76)
    names = sorted(n.literals(marker))
    require((len(display), len(helpers), len(names)) == (44, 8, 3), "candidate census")
    groups = recover_parents(n)
    rows, _ = scan(n, display | {m+len(marker) for m in names})
    tags, brackets = bracket(rows, display)
    anchors = [r for r in rows if r[2] in display]
    text = "".join(f"{p:x}\t{at:x}\t{dst:x}\t{name}\t{raw}\n" for p, at, dst, name, raw in rows).encode()
    proof = dict(display=hx(display), references=len(anchors), callers=len({r[0] for r in anchors}),
                 witness_sha256=digest(text), brackets=brackets)
    result = classify(proof, groups, names, helpers, rows, tags)
    return result, proof, text


def controls(n, proof):
    """Expose disjoint I/O users only after selecting each hidden destination."""
    display = {int(x, 16) for x in proof["display"]}
    helpers = {int(x, 16) for x in proof["helper_sets"]}
    markers = {int(x, 16) for x in proof["name_sets"]}
    rows, counts = scan(n, display | helpers | markers)
    tags, borders = bracket(rows, display)
    edges = []
    redact = []
    for p, at, addr, kind, raw in rows:
        if addr not in helpers:
            continue
        choices = [v for v in helpers if tags(p) & tags(v)]
        require(addr in choices and kind == "call" and raw.startswith("e8"), "disjoint I/O test")
        redact.append(at+1)
        edges.append(dict(owner=hex(p), site=hex(at), actual=hex(addr), choices=hx(choices)))
    names = {}
    parents = sorted(n.matches(PIN["outer"]))
    for off in NAMES:
        lit = datum(PIN["outer"], off)
        possibilities = sorted(n.literals(lit))
        require(len(possibilities) == len(parents) == 7, "name copies")
        for p, guess in zip(parents, possibilities, strict=True):
            require(n.disjoint_fields(PIN["outer"], p)[off] == guess, "name order control")
            redact.append(p+off)
        names[lit.decode()] = hx(possibilities)
    total = Counter(len(e["choices"]) for e in edges)
    require(total == {1: 18, 2: 2} and len({e["owner"] for e in edges}) == 10, "I/O control coverage")
    require(not any(counts[x] for x in markers) and
            {x for x in helpers if not counts[x]} == {0x46dcf90, 0x56161a0}, "surviving direct references")
    require(not (set(n.dyn.values()) & (helpers | markers)), "unexpected dynamic witness")
    return redact, dict(controls=edges, brackets=borders, names=names,
                        text_candidates={hex(x): counts[x] for x in sorted(helpers | markers)})


def ablations(proof, text):
    """Check identification after withholding whole Display users.

    A missing user can make an individual boundary mixed. Intersect all
    parents' possible labels, then keep any mixed payload border containing
    that label. Count losses of identification, including ambiguity.
    """
    display = {int(x, 16) for x in proof["display"]}
    edges = defaultdict(set)
    for row in text.decode().splitlines():
        owner, _, to, *_ = row.split()
        if int(to, 16) in display:
            edges[int(owner, 16)].add(int(to, 16))
    helpers = {int(x, 16) for x in proof["helper_sets"]}
    groups = {int(k, 16): v for k, v in proof["groups"].items()}
    all_pcs = sorted(edges)

    def changed(pcs):
        @lru_cache(None)
        def tags(pc):
            left = bisect_left(pcs, pc)-1
            right = bisect_right(pcs, pc)
            if left < 0 or right >= len(pcs):
                return set()
            return edges[pcs[left]] | edges[pcs[right]]

        def common(rows):
            return set.intersection(*(tags(int(p, 16)) for p in rows))

        result = {}
        for pc, group in groups.items():
            labels = common(group["parents"])
            io = {h for h in helpers if labels & tags(h)}
            names = {v["marker"] for v in groups.values() if labels & common(v["marker_end_users"])}
            if (labels != {int(group["display"], 16)} or not labels & tags(pc)
                    or not labels & common(group["other_payloads"])
                    or io != {int(group["helper"], 16)} or names != {group["marker"]}):
                result[hex(pc)] = dict(labels=hx(labels), helpers=hx(io), markers=sorted(names))
        return result

    for i in range(len(all_pcs)):
        require(not changed(all_pcs[:i]+all_pcs[i+1:]), "sensitive to one caller removal")
    results = {}
    for width in (2, 3, 4, 5, 6, 7, 8, 9, 10, 16, 32):
        failed = {str(j): r for j in range(width) if (r := changed(all_pcs[j::width]))}
        results[width] = dict(unique=width-len(failed), failed=failed)
    require(results[2]["unique"] == 2 and results[3]["unique"] == 3 and results[4]["unique"] == 3,
            "interleaved controls")
    return dict(leave_one_out=len(all_pcs), interleaved=results)
