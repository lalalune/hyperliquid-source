"""Two explicitly post-reveal trials. Never use original subject operands here."""
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import struct

from predict import (DEST, STATE, DIGEST, View, canonical, check, hidden, load, one,
                     peers, population, scoped, sha, twin, unique)

FIRST = "eb9f65d06b162a8832e2949773251d22ec1ade6f7c849fb8e6e8f836c04250af"


def find_ins(v, pc, n):
    start = v.ordered[bisect_right(v.ordered, pc)-1]
    seq = v.code(start)
    idx = one(j for j, ins in enumerate(seq) if ins.address == pc)
    chosen = seq[idx:idx+n]
    check(len(chosen) == n, "instruction count")
    return start, chosen


def ins_record(parent, seq):
    return dict(parent=parent, code=[[i.address, bytes(i.bytes).hex(), i.mnemonic, i.op_str]
                                     for i in seq])


def new(a, role, dest, rule):
    o, f = one((k, q) for (b, k), q in scoped()[0].items() if a == b and q["role"] == role)
    check(dest in f["candidates"], "outside alternatives")
    return dict(start=a, offset=o, role=role, target=dest, addend=f["addend"], kind=f["kind"],
                predicted=struct.pack("<i", dest-a-o+f["addend"]).hex(), proof=[rule])


def reserve(v, tables, root, subjects):
    source = {}
    for path, motifs in {
        "state_file_inputs_exchange.rs": [
            "sink.unit(&[11], b.bal);", "sink.word(&[12], b.last_pruned_deposit_block_number);",
            "sink.unit(&[14, 0], i);", "sink.unit(&[14, 1], a);", "sink.word(&[14, 2], 1);"],
        "state_file_inputs.rs": [
            "pub(super) fn unit(&mut self, path: &[u64], val: u64)",
            "self.word(&path_at(path, 0), val);", "self.put(&path_at(path, 1), &[]);"],
        "named_checkpoint_typed/bridge.rs": [
            'bal: u64 = "bal"', 'last_pruned_deposit_block_number: u64', 'C { i: u64, a: u64 }'],
    }.items():
        p = STATE / path
        lines = p.read_text().splitlines()
        uses = {k: [n for n, s in enumerate(lines, 1) if k in s] for k in motifs}
        check(all(uses.values()), "projection source")
        source[str(p)] = dict(sha256=sha(p.read_bytes()), lines=uses)

    # State+0xba0 in the compact projection. Derive bal from the state words
    # actually compared to reserve+8 in each withdrawal copy.
    records, balance_offsets = [], set()
    for pc in (0x2c3ef95, 0x5597c45, 0x559e505):
        parent, s = find_ins(v, pc, 4)
        check([i.mnemonic for i in s] == ["cmp", "je", "mov", "jmp"], "reserve reader")
        base = int(re.fullmatch(r"byte ptr \[rcx \+ (0x[0-9a-f]+)\], 0", s[0].op_str)[1], 16)
        check(s[2].op_str == f"r14, qword ptr [rcx + {base+8:#x}]", "reserve.i")
        start, cmp = find_ins(v, int(s[-1].op_str, 16), 6)
        check(parent == start and [i.mnemonic for i in cmp] ==
              ["mov", "add", "jb", "cmp", "jbe", "mov"], "arithmetic guard")
        check([cmp[i].op_str for i in (0, 1, 5)] == ["rax, r14", "rax, r13", "ax, 0x28"],
              "balance and amount registers")
        bal = int(re.fullmatch(r"rax, qword ptr \[rcx \+ (0x[0-9a-f]+)\]", cmp[3].op_str)[1], 16)
        balance_offsets.add(bal-base)
        records.append(dict(base=base, bal=bal, trace=ins_record(parent, s+cmp)))
    votes = []
    for pc in (0x28d0d58, 0x53902d4, 0x539b0f4):
        parent, s = find_ins(v, pc, 13)
        check([i.mnemonic for i in s] == ["test", "je", "movabs", "mov", "cmp", "jae", "mov",
              "cmp", "jae", "mov", "cmp", "ja", "jmp"], "reserve assignment guard")
        check([s[i].op_str for i in (2, 3, 4, 6, 7, 9, 10)] ==
              ["rdx, 0xccccccccccccccc", "rax, qword ptr [r15 + 0x10]", "rax, rdx",
               "rcx, qword ptr [r15 + 0x18]", "rcx, rdx", "edx, 1", "rax, rcx"], "vote bounds")
        owner, stores = find_ins(v, int(s[-1].op_str, 16), 3)
        m = re.fullmatch(r"qword ptr \[(r1[23]) \+ (0x[0-9a-f]+)\], rdx", stores[0].op_str)
        reg, off = m[1], int(m[2], 16)
        check(parent == owner and off in {d["base"] for d in records} and
              all(i.mnemonic == "mov" and i.op_str == f"qword ptr [{reg} + {off+j*8:#x}], {x}"
                  for j, (i, x) in enumerate(zip(stores, ("rdx", "rax", "rcx")))), "reserve stores")
        votes.append(ins_record(parent, s+stores))

    references = twin.leaves(v, tables, root)
    offset = unique(balance_offsets)
    check(len(references) == 15, "Bridge2")
    p, leaf = references[11]
    w, ptr = find_ins(v, p-15, 4)
    check(w == root and ptr[0].op_str == f"rax, [rdi + {offset:#x}]" and
          ptr[1].op_str == "qword ptr [rsp + 0xe8], rax" and
          ptr[2].address == p and ptr[3].op_str == "qword ptr [rsp + 0xf0], rax", "balance receiver")
    w, rp = find_ins(v, references[14][0]-8, 3)
    check(w == root and rp[0].op_str == "qword ptr [rsp + 0x118], rdi" and
          rp[2].op_str == "qword ptr [rsp + 0x120], rax", "enum receiver at zero")
    a = tables[references[14][1]][2]
    ns = [t for _, t in references if tables[t][:2] == (8, 8)]
    def is_pair(t):
        b = twin.indirect(v, tables[t][2])
        if b not in v.sizes:
            return False
        z = [j for _, j in twin.leaves(v, tables, b)]
        return (len(z) == 2 and tables[z[0]][:4] == tables[references[12][1]][:4] and
                tables[z[1]][:2] == (0, 1))
    check(leaf == unique(t for t in ns if is_pair(t)), "distinct unit in parent")
    check(not is_pair(references[12][1]), "raw sibling control")
    members = twin.leaves(v, tables, tables[leaf][2])
    empty = tables[members[1][1]][2]
    check(all("rdi" not in i.op_str for i in v.code(empty)), "empty child reads source")
    body = bytes.fromhex(subjects[a][1]["body"])
    projected = [(i.address-a, i.mnemonic, i.op_str) for i in hidden.instructions(body, a)]
    check(all(u in projected for u in [(10, "lea", "rax, [rdi + 8]"), (14, "add", "rdi, 0x10"),
          (47, "mov", "qword ptr [rsp + 0x18], rax"), (66, "mov", "qword ptr [rsp + 0x30], rax")]),
          "one compiler descriptor for both payloads")
    return dict(sources=source, withdrawals=records, votes=votes, balance_offset=offset,
                parent=ins_record(root, ptr+rp), word_alternatives={t: tables[t] for t in ns},
                members=[(pc, j, tables[j]) for pc, j in members], empty=ins_record(empty, v.code(empty)),
                replacement=new(a, "leaf0", leaf, "shared Bridge2 quantity with empty second child"))


def compiler(families):
    bank = one(m for m in families["constructors"] if m["count"] == 3)
    variants = {}
    for line in (DEST/"boat.log").read_text().splitlines():
        if line.startswith("{"):
            variants.update(json.loads(line))
    check(sorted(variants) == ["mixed", "nonpic", "private", "split"], "probe passes")
    outcomes = {}
    for label, build in variants.items():
        result = {}
        for h in ("upper_three", "lower_three"):
            row = build[h]
            is_equal = all(row[key] == bank[key] for key in ("body", "fields"))
            check(is_equal == (label in ("split", "mixed") or label == "private" and h == "upper_three"),
                  "constructor body result")
            result[h] = dict(equal=is_equal, binding=row["binding"], size=row["length"])
        for h in ("upper_user", "lower_user"):
            if h not in build:
                continue
            rows = [r for r in build[h]["fields"] if r[3].endswith("_three")]
            expected = [9] if h == "upper_user" else ([4, 4] if label == "nonpic" else [4, 9])
            check([r[1] for r in rows] == expected and all(r[2] == -4 for r in rows),
                  "call form changed")
            result[h] = rows
        outcomes[label] = result
    return outcomes


def broad(v):
    """Look for actual counterexamples before testing the narrower family."""
    slots = {k: v.dyn[k] for k in v.got if v.dyn.get(k) in v.sizes}
    functions = set(slots.values())
    direct, got = defaultdict(list), defaultdict(list)
    buf, base = v.parts[".text"], v.base[".text"]
    for m in re.finditer(rb"[\xe8\xe9]|\xff[\x15\x25]", buf):
        x = m.end()
        if x+4 > len(buf):
            continue
        addr = hidden.at_target(buf, base, x)
        pc = base + m.start()
        if len(m.group()) == 1 and addr in functions:
            direct[addr].append(pc)
        if len(m.group()) == 2 and addr in slots:
            got[slots[addr]].append(pc)

    def witness(candidates):
        for pc in candidates:
            j = bisect_right(v.ordered, pc)
            if not j:
                continue
            a = v.ordered[j-1]
            if not a <= pc < a+v.sizes[a]:
                continue
            for i in v.code(a):
                if i.address == pc and i.mnemonic in ("call", "jmp"):
                    return ins_record(a, [i])
                if i.address > pc:
                    break

    overlaps = {}
    for k in sorted(set(direct) & set(got)):
        f, g = witness(direct[k]), witness(got[k])
        if f and g:
            overlaps[k] = dict(direct=f, got=g)
    check(len(overlaps) == 7, "unrestricted linkage counterexamples")
    return dict(slot_count=len(slots), destinations=len(functions), mixed=overlaps)


def stream(v, families, subjects, tables, root, initial):
    constructors = peers.discover_ctors(v, families)
    slots = {k: v.dyn[k] for k in v.got if v.dyn.get(k) in constructors}
    sites = v.incoming(set(constructors) | set(slots))
    direct = defaultdict(list)
    indirect = defaultdict(list)
    for t, incoming in sites.items():
        for parent, pc in incoming:
            ins = one(i for i in v.code(parent) if i.address == pc)
            if ins.mnemonic not in ("jmp", "call"):
                continue
            check((t in slots) == ("rip" in ins.op_str), "unexpected linkage")
            if t in slots:
                indirect[slots[t]].append([parent, pc, t])
            else:
                direct[t].append([parent, pc])
    check(len(constructors) == 393 and len(direct) == 24 and len(indirect) == 6 and
          not (direct.keys() & indirect.keys()) and set(indirect) == set(slots.values()),
          "compiler-linked cohort dissent")
    check(sum(n == 3 for n in constructors.values()) == 85, "three-child scope")
    broader = broad(v)
    check(not (constructors.keys() & broader["mixed"].keys()), "counterexample also in cohort")
    prior = one(q for q in initial["records"] if q["start"] == root)
    child = prior["support"]["visitor"]
    r = one(q for q in load("queries.json") if q["start"] == root)
    obj = load("objects.json")[r["family"]][str(r["model"])]
    m = subjects[root][1]
    j = one(i for i, f in enumerate(m["fields"]) if f["offset"] == prior["offset"])
    ref = one(obj["sections"])["symbols"][j]
    check(m["fields"][j]["kind"] == 4 and ref.startswith(".text.") and "8children" in ref,
          "direct local constructor symbol")
    # Reconstruct the maximal contiguous run. Move back over three-child
    # visitors sharing the same consumer and then all of the arity-3 ctors.
    group = twin.equivalent(v, child)[1][-1][1]
    z = v.ordered.index(child)
    visits, options = [], []
    def previous(n):
        return n > 0 and (v.ordered[n-1]+v.sizes[v.ordered[n-1]]+15) & ~15 == v.ordered[n]
    while True:
        a = v.ordered[z]
        if v.sizes[a] != v.sizes[child] or len(twin.leaves(v, tables, a)) != 3:
            break
        if twin.equivalent(v, a)[1][-1][1] != group:
            break
        visits.append(a)
        check(previous(z), "gap before aggregate")
        z -= 1
    while constructors.get(v.ordered[z]) == 3:
        a = v.ordered[z]
        options.append(a)
        if not previous(z):
            break
        z -= 1
    # If sharing a GOT-bound constructor were allowed, both remain possible.
    check(len(visits) == 2 and len(options) == 2, "unexpected neighborhood")
    check(len({twin.equivalent(v, q)[0] for q in options}) == 1 and
          len({tuple(twin.equivalent(v, q)[1]) for q in options}) == 1, "constructor disagreement")
    dest = unique(a for a in options if a not in slots.values())
    check(dest != prior["target"] and prior["target"] in indirect, "retain first miss")
    for alt in ([], options):
        try:
            unique(alt)
        except ValueError:
            continue
        raise ValueError("silently resolved an ambiguous constructor")
    # Check each reference against the binding class visible independently
    # in the dynamic relocation list. This does not predict the address of
    # each of those separate calls.
    classes = Counter()
    for k, calls in direct.items():
        for caller, pc in calls:
            check(k not in slots.values(), "direct/GOT overlap")
            classes["direct"] += 1
    for k, calls in indirect.items():
        for caller, pc, slot in calls:
            check(k in slots.values() and slots[slot] == k, "no GOT")
            classes["got"] += 1
    return dict(broader=broader, compiler=compiler(families), constructors=constructors,
                dynamic_slots=slots, direct=dict(direct), indirect=dict(indirect), call_counts=classes,
                direct_symbol=ref, contiguous_visitors=visits, contiguous_constructors=options,
                equal_unlinked=[twin.equivalent(v, a) for a in options],
                replacement=new(root, "near_children", dest, "local constructor run, no mixed GOT binding"))


def both(projected):
    raw = (DEST/"forecast.json").read_bytes()
    check(sha(raw) == FIRST, "lost initial prediction")
    prior = json.loads(raw)
    models, subjects = population.inputs(projected)
    profile = {q["start"]: q["size"] for q in load("queries.json")}
    def run(fill):
        v = View(profile, fill)
        tables = population.catalogue(v, subjects)
        pairs = twin.pair_inputs(v, tables)
        def root(slot):
            p = one(r for r in pairs if r[0] == f"qword ptr [rdi + {0x78+slot*8:#x}]")
            return unique(twin.indirect(v, tables[t][2]) for t in p[2::2])
        return dict(target_sha256=DIGEST, first_sha256=FIRST, post_reveal=True,
                    reserve=reserve(v, tables, root(8), subjects),
                    stream=stream(v, models, subjects, tables, root(48), prior))
    first = run(0)
    check(canonical(first) == canonical(run(0xcc)), "redaction-dependent review")
    return first


if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("projection", type=Path)
    p.add_argument("--output", type=Path)
    args = p.parse_args()
    results = both(args.projection)
    report = canonical(results)
    if args.output:
        args.output.write_bytes(report)
    else:
        check((DEST/"review.json").read_bytes() == report, "review drift")
    for key in ("reserve", "stream"):
        r = results[key]["replacement"]
        print("post-reveal", key, hex(r["start"]), r["offset"], hex(r["target"]), r["predicted"])
    s = results["stream"]
    print("constructor destinations", len(s["constructors"]), "direct", len(s["direct"]),
          "got", len(s["indirect"]), "calls", dict(s["call_counts"]))
    print("mixed counterexamples", len(s["broader"]["mixed"]), "of", s["broader"]["destinations"])
    print(sha(report), "review.json")
