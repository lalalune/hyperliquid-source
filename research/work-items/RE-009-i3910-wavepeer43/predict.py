"""RE-009 #3910. Produce a conditional placement before opening any subject."""
import argparse
from collections import Counter, defaultdict
from pathlib import Path
import json
import struct
import sys

DEST = Path(__file__).resolve().parent
HOME = Path("research/work-items/RE-009-i3910-raywave42")
sys.path.insert(0, str(HOME))
import hidden
from hidden import DIGEST, View, check, load, one, sha
import population
import peers
import twin
import wrappers

STATE = Path("src/node115-abci/src/state")
TYPED = STATE / "named_checkpoint_typed"
SOURCES = {
    TYPED / "stake.rs": [
        "epoch_states: BTreeMap<u64, EpochState>", "active_epoch: u64", "cur_epoch: u64",
        "jail_until: UserMap<DateTime>", "signer_to_last_manual_unjail_time: UserMap<DateTime>",
        "retired_signers: UserMap<RetiredSigner>", "validator: User", "last_epoch_round: u64",
        "validator_to_staged_rewards: UserMap<Wei>", "self_delegation_requirement: Wei",
        "lsc: DateTime", "round_to_val: BTreeMap<u64, V>", "start_time: DateTime",
    ],
    TYPED / "bridge.rs": [
        "eth_id_to_deposit_votes: Tracker<EventId,", "finished_deposits_data: BTreeMap<EventId,",
        "withdrawal_signatures: Tracker<UserNonce,", "withdrawal_finalized_votes: Tracker<UserNonce,",
        "finished_withdrawal_to_time: BTreeMap<UserNonce, DateTime>",
        "dvs: BTreeMap<User, DepositStats>", "ms: Option<DateTime>", "nv: u64", "ne: u64",
        "last_pruned_deposit_block_number: u64", "r: Reserve", "C { i: u64, a: u64 }",
    ],
    TYPED / "timers.rs": [
        "pub struct Schedule(pub Vec<(DateTime, Vec<DelayedAction>)>);",
        "delayed_actions: Schedule", "ldb: UserMap<DateTime>", "gm: u64",
        "gpc: GossipPriorityParams", "mdb: Wei",
    ],
    STATE / "state_trackers.rs": [
        "pub spot_to_range: BTreeMap<Spot, Option<Range>>",
        "pub reserve_accumulators: Option<BTreeMap<Spot, ReserveAccumulator>>",
    ],
}


def canonical(obj):
    return (json.dumps(obj, sort_keys=True, indent=2) + "\n").encode()


def source_contracts():
    evidence = {}
    for p, motifs in SOURCES.items():
        text = p.read_text().splitlines()
        rows = {k: [n for n, s in enumerate(text, 1) if k in s] for k in motifs}
        check(all(rows.values()), "missing type evidence " + str(p))
        evidence[str(p)] = dict(sha256=sha(p.read_bytes()), mentions=rows)
    return evidence


def unique(options):
    choices = set(options)
    check(len(choices) == 1, "missing or ambiguous role")
    return one(choices)


def blocked(view, profile):
    failures = 0
    for p, n in profile.items():
        check(p not in view.starts and p not in view.sizes, "FDE leak")
        for a, z in ((p, n), (p-1, 2), (p+n-1, 2)):
            try:
                view.at(a, z)
            except ValueError:
                failures += 1
            else:
                raise ValueError("read inside holdout")
    return failures


def scoped():
    data = load("forecast.json")
    check(data["sha256"] == DIGEST, "wrong pin")
    eligible, reserved = {}, []
    for row in data["records"]:
        for f in row["fields"]:
            if f["target"] is not None:
                continue
            key = (row["start"], f["offset"])
            if f.get("terminal") == [[0x141b9b0, 0x141a020]]:
                reserved.append(key)
            else:
                eligible[key] = f
    check(len(eligible) == 16 and len(reserved) == 25, "field scope")
    return eligible, reserved


def project(v, families, subjects, profile):
    eligible, reserved = scoped()
    tables, anchors, exterior, groups, conflicts = population.discover(v, families, subjects)
    check(not (set(profile) & set(exterior)), "held out peers")
    rows, methods, witnesses = {}, {}, {}
    facts = dict(sources=source_contracts(), inputs={}, tables=methods, outside=witnesses)
    controls = dict(blocked=blocked(v, profile))
    counts = peers.discover_ctors(v, families)
    launches = twin.pair_inputs(v, tables)
    roots = {}
    for slot in (8, 9, 10, 22, 36, 40, 41, 48, 53):
        cap = f"qword ptr [rdi + {hex(0x78 + 8 * slot)}]"
        pair = one(r for r in launches if r[0] == cap)
        left, right = pair[2], pair[4]
        a = unique(twin.indirect(v, tables[t][2]) for t in (left, right))
        roots[slot] = a
        facts["inputs"][slot] = dict(pair=pair, entry=a, tables=[tables[left], tables[right]])

    def inspect(a):
        check(a in v.sizes and a not in profile, "forbidden witness")
        refs = twin.leaves(v, tables, a)
        witnesses[a] = dict(size=v.sizes[a], sha256=sha(v.at(a, v.sizes[a])), leaves=refs)
        for _, t in refs:
            methods[t] = tables[t]
        return [t for _, t in refs]

    def path(slot, *indices):
        a = roots[slot]
        for index in indices:
            t = inspect(a)[index]
            a = twin.indirect(v, tables[t][2])
        return t

    def links(t):
        methods[t] = tables[t]
        return tables[t][2:4]

    def writer(t):
        return twin.indirect(v, links(t)[0])

    def slot_entry(slot, index=None):
        return roots[slot] if index is None else writer(path(slot, index))

    def infer(a, role, dest, rule, evidence):
        off, f = one((o, f) for (b, o), f in eligible.items() if b == a and f["role"] == role)
        fam, model, _ = subjects[a]
        r = one(i for i in model["fields"] if i["offset"] == off)
        check(f["addend"] == r["addend"] == -4 and f["kind"] == r["kind"], "compiler RELA")
        check(population.lane(fam, model, r) == role and (a, off) not in rows, "misclassified")
        check(dest in f["candidates"], "outside predecessor choices")
        if role.startswith("leaf"):
            check(tables[dest][:2] == tuple(r["leaf"][1:]), "type size")
            for t in f["candidates"]:
                methods[t] = tables[t]
        raw = struct.pack("<i", dest + f["addend"] - a - off)
        rows[a, off] = dict(start=a, offset=off, role=role, target=dest,
                            addend=f["addend"], kind=f["kind"], predicted=raw.hex(),
                            proof=[rule], support=evidence, choices=f["candidates"])

    # Map layouts. Source field order is projected onto the disjoint parent's
    # descriptor LEAs. Repeated fields can share a single LEA.
    def choices(a, role):
        return one(f["candidates"] for (b, _), f in eligible.items()
                   if a == b and role == f["role"])

    def compiled_map(a):
        compatible = []
        for i, m in enumerate(families["maps"]):
            try:
                relas = v.bindings(a, m)
            except ValueError:
                continue
            if all(tables[relas[f["offset"]]][:2] == tuple(f["leaf"][1:])
                   for f in m["fields"] if "leaf" in f):
                compatible.append((i, relas))
        check(compatible, "exterior map template")
        x = inspect(a)
        witnesses[a]["maps"] = compatible
        check(len(x) == 3 and all(
            [e[f["offset"]] for f in families["maps"][i]["fields"] if "leaf" in f] == x
            for i, e in compatible), "exterior compiler roles")
        return x

    # Preserve distinctions between a raw 12-byte timestamp and a nested
    # single-child record with exactly the same size and alignment.
    time = path(10, 19)
    check(tables[time][:2] == (12, 4) and tables[path(9, 2, 1)][2:4] == links(time),
          "CStaking.lsc and EpochState.start_time")
    other = one(t for t in choices(slot_entry(10, 10), "leaf1") if t != time)
    wrapper = writer(other)
    inspect(wrapper)
    got = [x for _, x in twin.equivalent(v, wrapper)[1] if x in v.got]
    check([v.dyn[x] for x in got] == list(reversed(links(time))) and
          counts[links(other)[1]] == 1, "DateTime wrapper negative")
    time_support = dict(leaf=time, same_methods=path(9, 2, 1), wrapped=other, slots=got)
    for k, i, role in ((10, 10, "leaf1"), (8, 8, "leaf1"), (41, 0, "leaf0"), (41, 2, "leaf1")):
        infer(slot_entry(k, i), role, time, "direct DateTime, CStaking.lsc", time_support)

    # Two calls with the UserNonce key and one with the EventId key.
    def tracker_key(i):
        return compiled_map(writer(path(8, i, 2)))[0]

    nonces = [tracker_key(i) for i in (6, 7)]
    nonce = unique(nonces)
    event = tracker_key(0)
    nonce_members = inspect(writer(nonce))
    event_members = inspect(writer(event))
    check([tables[t][0] for t in nonce_members] == [20, 8], "UserNonce")
    check([tables[t][0] for t in event_members] == [8, 1, 32], "EventId distinct fields")
    infer(slot_entry(8, 8), "leaf0", nonce, "withdrawal tracker keys", nonces)
    infer(slot_entry(8, 1), "leaf0", event, "deposit tracker key", event_members)
    controls["independent_nonce_peers"] = int(nonces[0] == nonces[1]) * 2

    # Same application type on both sides of two different object boundaries.
    # Capture the observed role, not just a coincident identical tail jump.
    spot = compiled_map(roots[36])[0]
    spot_member = path(36, 1, 0)
    check(links(spot) == links(spot_member), "ReserveAccumulator.spot")
    h = slot_entry(22, 0)
    aliases = [t for t in choices(h, "leaf0") if links(t) == links(spot)]
    check(len(aliases) > 1, "lost Spot aliases")
    infer(h, "leaf0", spot, "Spot key in reserve_accumulators",
          dict(reserve_member=spot_member, same_pair=aliases))

    # An epoch newtype is distinguished from a bare u64 by its actual method
    # pair, shared by active_epoch and cur_epoch. Keep both tracker controls.
    epoch_roles = [tracker_key(i) for i in (9, 10)]
    epoch = unique(t for t in choices(slot_entry(9, 0), "leaf0")
                   if links(t) == links(path(9, 1)))
    check(epoch == unique(epoch_roles), "epoch trackers")
    infer(slot_entry(9, 0), "leaf0", epoch, "epoch newtype and validator-set keys",
          dict(active=path(9, 1), trackers=epoch_roles))

    wei = unique([path(10, 16), path(53, 4)])
    check(counts[links(wei)[1]] == 2, "amount constructor")
    infer(slot_entry(10, 13), "leaf1", wei, "Wei in self_delegation_requirement and mdb",
          dict(leaf=wei, children=inspect(writer(wei))))

    round_tables = [path(10, i, 0, 0) for i in (0, 8)]
    round_keys = [compiled_map(writer(path(10, i, 0, 1)))[0] for i in (0, 8)]
    round_leaf = unique(round_tables + round_keys)
    retired = slot_entry(10, 11)
    def match_retired(t):
        children = inspect(writer(t))
        return (len(children) == 2 and tables[children[0]][:2] == (20, 1) and
                children[1] == round_leaf and counts.get(links(t)[1]) == 2)
    selection = unique(t for t in choices(retired, "leaf1") if match_retired(t))
    infer(retired, "leaf1", selection, "RetiredSigner validator and last_epoch_round",
          dict(round_fields=round_tables, round_keys=round_keys))

    # Reserve uses two copies of the same non-tag word. DepositStats uses
    # two copies of that word after an optional DateTime.
    word = unique([path(8, 12), event_members[0]])
    stats = slot_entry(8, 4)
    fields = [path(8, 5), word]
    stats_t = unique(t for t in choices(stats, "leaf1") if inspect(writer(t)) == fields
                     and counts.get(links(t)[1]) == 3)
    infer(stats, "leaf1", stats_t, "DepositStats Option<DateTime>, nv and ne", fields)
    reserve = slot_entry(8, 14)
    m = subjects[reserve][1]
    lea = [i for i in hidden.instructions(bytes.fromhex(m["body"]), reserve)
           if i.mnemonic == "mov" and i.op_str in
           ("qword ptr [rsp + 0x18], rax", "qword ptr [rsp + 0x30], rax")]
    check(len(lea) == 2 and tables[word][2] == writer(word), "one leaf reused for two fields")
    infer(reserve, "leaf0", word, "Reserve::C repeated ordinary u64",
          dict(consumer_offsets=[i.address-reserve for i in lea], ordinary=word))

    # Among U8-aligned receiver peers the same single-child enum shape
    # distinguishes ordinary gm from NonZeroU64 and the u32 variant.
    priority = slot_entry(53, 1)
    full_receiver = subjects[priority][1]["receiver"]
    match, far = [], []
    for a, (kind, model, e) in sorted(exterior.items()):
        roles = peers.role_map(kind, model, e)
        r = model.get("receiver")
        if "far_children" not in roles or not r or r[0] != full_receiver[0]:
            continue
        pair = roles["far_visit"], roles["far_children"]
        actual = tuple(v.dyn[t] for t in pair)
        candidate = dict(entry=a, family=kind, receiver=r, got=pair, methods=actual,
                         terminal=[twin.indirect(v, b) for b in actual])
        far.append(candidate)
        if kind == "enums" and r == full_receiver and actual == links(word):
            match.append(pair)
            inspect(a)
    selected = unique(match)
    check(len(set(tuple(c["got"]) for c in far)) == 3 and
          any(c["methods"] == links(path(9, 3)) for c in far), "far alternatives")
    for role, slot in zip(("far_visit", "far_children"), selected):
        infer(priority, role, slot, "single-member gm, direct ordinary u64", far)

    # Re-derive the two compiled children, keeping all 58 historical
    # subjects absent, including their other already predicted fields.
    probes, _ = wrappers.active(v, families, tables, exterior, groups)
    graph = v.incoming({r["start"] for r in probes})
    visits, owners = wrappers.predict(v, subjects, anchors, tables, probes, graph)
    facts.update(probes=probes, owners=owners)
    s = roots[48]
    a = unique(x for (pc, _), x in visits.items() if pc == s)
    children = inspect(a)
    check(len(children) == 3 and children[1] == children[0]+40, "aggregate descriptors")
    cluster = []
    for t, (_, _, b, c, _) in sorted(tables.items()):
        if v.sizes.get(b) != v.sizes[a] or counts.get(c) != 3:
            continue
        leading = [k for _, k in twin.leaves(v, tables, b)]
        if len(leading) != 3 or leading[-1] != children[-1]:
            continue
        check(leading[:2] == [children[0]-80, children[0]-40], "adjacent descriptor family")
        check(b + ((v.sizes[b]+15) & ~15) == a, "adjacent compiler functions")
        check(twin.equivalent(v, b)[1][-1][1] == twin.equivalent(v, a)[1][-1][1],
              "shared aggregate consumer")
        cluster.append(dict(peer=b, anchor=t, fields=inspect(b), ctor=c))
    stream_ctor = unique(x["ctor"] for x in cluster)
    same = []
    for t, (_, _, b, c, _) in sorted(tables.items()):
        if c == stream_ctor:
            same.append(dict(visitor=b, length=v.sizes.get(b), distinct=len(inspect(b))))
    check(len(same) >= 2 and all(r["length"] == v.sizes[a] and r["distinct"] == 3
                                 for r in same), "aggregate peer dissent")
    neighbors = []
    for c, n in sorted(counts.items()):
        if n == 3 and 0 < a-c < 512:
            uses = [(t, b, v.sizes.get(b)) for t, z in tables.items() for b in [z[2]] if z[3] == c]
            neighbors.append(dict(ctor=c, uses=uses))
    check(len(neighbors) > 1, "no adjacent alias")
    infer(s, "near_children", stream_ctor, "adjacent three-field aggregate family",
          dict(visitor=a, peer=cluster, corroboration=same, alternatives=neighbors))

    # Both direct wrapper peers use the same constructor for this map
    # family. A descriptor's constructor by itself does not suffice.
    l = roots[40]
    a = unique(x for (pc, _), x in visits.items() if pc == l)
    children = inspect(a)
    neighbors = []
    for b, (kind, m, e) in sorted(exterior.items()):
        r = peers.role_map(kind, m, e)
        if not all(k in r for k in ("near_children", "near_visit")):
            continue
        c, inner = r["near_children"], r["near_visit"]
        if counts.get(c) != 3 or inner not in v.sizes:
            continue
        z = inspect(inner)
        if len(z) == 3 and z[-1] == children[-1]:
            check(twin.equivalent(v, inner)[1][-1][1] == twin.equivalent(v, a)[1][-1][1],
                  "map peers unwind")
            inspect(b)
            neighbors.append(dict(wrapper=b, ctor=c, visitor=inner, fields=z))
    candidates = sorted({c for t, (_, _, b, c, _) in tables.items()
                         if b in exterior and exterior[b][0] == "maps"
                         and inspect(b)[-1] == children[-1]})
    check(len(neighbors) >= 2 and len(candidates) >= 2, "missing paired wrapper controls")
    for r in neighbors:
        check(unique(q["ctor"] for q in neighbors if q != r) == r["ctor"], "near leave-one-out")
    controls["direct_wrapper_holdouts"] = len(neighbors)
    infer(l, "near_children", unique(r["ctor"] for r in neighbors),
          "direct map wrapper peers", dict(visitor=a, peers=neighbors, alternatives=candidates))

    check(set(rows) == set(eligible), "lost or additional predictions")
    for a, b in ((time, other), (stream_ctor, one(r["ctor"] for r in neighbors[:1])),
                 (event, nonce), (spot, next(t for t in aliases if t != spot))):
        for values in ([a, b], []):
            try:
                unique(values)
            except ValueError:
                controls["ambiguity_or_absence"] = controls.get("ambiguity_or_absence", 0) + 1
            else:
                raise ValueError("spurious unique")
    # Every entry of 'subjects' is redacted. The five retained masks in mixed
    # rows are not ours. A forecast does not depend on their eventual values.
    return dict(target_sha256=DIGEST, omitted=profile, controls=controls, facts=facts,
                reserved=reserved, records=[rows[k] for k in sorted(rows)])


def forecast(projected):
    families, subjects = population.inputs(projected)
    profile = {q["start"]: q["size"] for q in load("queries.json")}
    first = project(View(profile, 0), families, subjects, profile)
    other = project(View(profile, 0xcc), families, subjects, profile)
    check(canonical(first) == canonical(other), "redaction-dependent projection")
    return first


if __name__ == "__main__":
    p = argparse.ArgumentParser(allow_abbrev=False)
    p.add_argument("projection", type=Path)
    p.add_argument("--output", type=Path)
    opt = p.parse_args()
    result = forecast(opt.projection)
    raw = canonical(result)
    print("joint omission agreement", len(result["omitted"]), sum(result["omitted"].values()))
    for q in result["records"]:
        print(f'{q["start"]:#x}+{q["offset"]} {q["role"]} {q["target"]:#x} {q["predicted"]} {q["proof"][0]}')
    print("controls", result["controls"])
    print(sha(raw), "forecast.json")
    if opt.output:
        opt.output.write_bytes(raw)
    else:
        check(raw == (DEST / "forecast.json").read_bytes(), "forecast changed")
