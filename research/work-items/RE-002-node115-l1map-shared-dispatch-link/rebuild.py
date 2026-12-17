"""Verify two shared growth slots from disjoint callers of an entry specialization."""
import argparse
import json
import mmap
from pathlib import Path
import runpy
import tempfile

import capstone as cs

HERE = Path(__file__).resolve().parent
X = runpy.run_path(str(HERE.parent / "RE-002-node115-l1map-queue-cleanups-link" / "rebuild.py"))
A, C, PAIRS, PROFILE, require, digest, place, R, PREV = [X[k] for k in
    ("A", "C", "PAIRS", "PROFILE", "require", "digest", "place", "R", "PREV")]


def generate(root, objects, prior, image):
    require(digest(image) == A["TARGET"], "node #115 target")
    doc, rows, inputs, entries = R["load"](root, objects, prior)
    links = prior["PREV"]["relative_relocations"](image)
    frames = {r["start"]: r for r in prior["PREV"]["fde_extents"](image)[1] if r["section"] == ".text"}
    comparison = (PREV / "partial-comparison.json").read_bytes()
    data = json.loads(comparison)
    measured = {r["start"]: r for r in data["records"] if r["length"] == 271}
    require(data["target_sha256"] == A["TARGET"] and doc == data["parent_sha256"]
            and set(measured) == {0x4546250, 0x57e9f40}, "unresolved growth cohort")
    name, = {r["source_symbol"] for r in measured.values()}
    cohort = {v for v, r in rows.items() if r["symbol"] == name}
    require(len(cohort) == 7, "dispatch family")
    sizes, body, inspect, references = X["index"](image, frames, cohort)
    calls = references(cohort)
    paired = {}
    for row in entries:
        queue, = [f for f in row["fields"] if f["role"] == "10insert_mut"]
        tree, = [f for f in row["fields"] if f["role"] == "12insert_entry"]
        v, t, entry = queue["destination"], tree["destination"], row["start"]
        if v not in cohort:
            continue
        require(v not in paired and sizes[entry] == 206 and sizes[t] == 263
                and digest(body(entry)) == row["sha256"] and queue["symbol"] == name,
                "entry and tree specialization")
        sites = sorted({s["start"] for s in calls[v]})
        require(entry in sites, "missing dispatch reference")
        other = []
        for caller in sites:
            edges = inspect(caller)[0]
            tq = [pos for pos, q in edges if q == t]
            vq = [pos for pos, q in edges if q == v]
            require(tq and vq, "separate caller does not reach both FDEs")
            other.append(dict(caller=caller, length=sizes[caller], sha256=digest(body(caller)),
                              tree_calls=tq, queue_calls=vq))
        paired[v] = dict(dispatch=entry, dispatch_shape=row["source_sha256"], tree=t,
                         tree_sha256=digest(body(t)), callers=other)
    require(paired.keys() == cohort and len({r["dispatch_shape"] for r in paired.values()}) == 1,
            "dispatch equivalence class")
    winners = {}
    for region in (0x24, 0x45, 0x57):
        winners[region], = [v for v in cohort if v >> 20 == region and len(paired[v]["callers"]) > 1]
    require(set(winners.values()) - measured.keys() == {winners[0x24]}, "regional classification")
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    witnesses = {}

    def slot(v):
        instructions = list(md.disasm(body(v), v))
        require(instructions[-1].address+instructions[-1].size == frames[v]["end"], "GOT witness")
        x, = [x for x in instructions if x.address < v+82 and x.mnemonic == "call"
              and x.bytes[:2] == b"\xff\x15"]
        q = x.address + x.size + x.disp
        require(links[q] in frames, "GOT linkage")
        witnesses[v] = dict(sha256=digest(body(v)), length=sizes[v], instruction=x.address-v,
                            slot=q, callee=links[q])
        return q

    def bracket(v):
        before = max(t for t in frames if t < v)
        after = min(t for t in frames if t > v)
        q = slot(before)+8
        require(q+8 == slot(after) and sizes[links[q]] == 152, "single gap")
        return q

    reference = winners[0x24]
    alternate, = [v for v in cohort if v >> 20 == 0x24 and v != reference]
    target, wrong = bracket(reference), bracket(alternate)
    require(target != wrong, "brackets collide")
    # A disjoint 671-byte caller recurs with the exact same indirect targets
    # and direct calls to the same helper, a 995-byte peer and the 206-byte dispatch.
    outer = {}
    for v, caller in ((reference, 0x28b5120), (winners[0x57], 0x537d0a0)):
        require(sizes[caller] == 671, "outer dispatch witness")
        ins = list(md.disasm(body(caller), caller))
        require(ins[-1].address+ins[-1].size == frames[caller]["end"], "outer decode")
        signature = []
        for x in ins:
            if x.mnemonic != "call":
                continue
            op = x.operands[0]
            if op.type == cs.x86.X86_OP_IMM:
                q = op.imm
                if q == paired[v]["dispatch"]:
                    q = "entry"
                elif sizes.get(q) == 995:
                    q = "peer"
            elif op.type == cs.x86.X86_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP:
                q = x.address+x.size+x.disp
            else:
                continue
            signature.append((x.address-caller, q))
        require({"entry", "peer"} <= {q for _, q in signature}, "outer references")
        outer[caller] = dict(sha256=digest(body(caller)), dispatch=paired[v]["dispatch"], calls=signature)
    require(len({tuple(r["calls"]) for r in outer.values()}) == 1, "outer reference signature")

    plans = {}
    for v, r in sorted(measured.items()):
        obj, sym, raw, fields = inputs[v]
        slots = r["bindings"].copy()
        require(slots[0] is None and len(r["relocations"]) == 1 and
                digest(place(v, raw, fields, slots)) == r["sha256"], "partial proof")
        slots[0] = target
        plans[v] = place(v, raw, fields, slots), slots

    archive, records = bytearray(), []
    for v, (linked, slots) in plans.items():
        r = measured[v]
        obj, sym, raw, fields = inputs[v]
        native = prior["read_va"](image, v, sizes[v])
        require(linked == native and digest(linked) == r["target_sha256"] and
                prior["read_va"](image, v+1, len(raw)) != linked, "raw placement")
        tests = []
        for i in range(len(slots)+1):
            alt = slots.copy()
            if i == len(slots):
                alt[0] = wrong
            else:
                alt[i] += 8
            control = place(v, raw, fields, alt)
            tests.append(sum(a != b for a, b in zip(native, control)))
        require(all(tests), "negative control")
        unwind = prior["profile"](image, frames[v], obj, sym, links)
        require(unwind == r["unwind"], "unwind witness")
        records.append(dict(id=r["id"], start=v, length=len(raw), end=v+len(raw), source_symbol=name,
                            dependency="rust-alloc", source_sha256=digest(raw), source_offset=0,
                            offset=len(archive), sha256=digest(linked), fields=fields, bindings=slots,
                            before_raw_equal_bytes=r["before_raw_equal_bytes"], partial_equal_bytes=r["raw_equal_bytes"],
                            wrong_per_reference=tests[:-1], wrong_binding_mismatches=sum(tests[:-1]),
                            rejected_slot=wrong, rejected_mismatches=tests[-1], unwind=unwind))
        archive.extend(linked)
    source, = {inputs[v][2] for v in cohort}
    report = dict(target_sha256=A["TARGET"], target="node115", source_sha256=digest(source),
                  previous_sha256=digest(comparison), linked_sha256=digest(archive), bytes=len(archive),
                  raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records), records=records,
                  partial_equal_bytes=sum(r["partial_equal_bytes"] for r in records), paired=paired,
                  chosen=winners, brackets=witnesses, outer=outer)
    return {"source-code.bin": source, "linked-code.bin": bytes(archive),
            "linked-comparison.json": (json.dumps(report, indent=2)+"\n").encode()}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--objects", type=Path)
    parser.add_argument("--evidence-root", type=Path, default=HERE.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    root = args.evidence_root.resolve() / PAIRS
    script = root / "rebuild.py"
    require(digest(script.read_bytes()) == PROFILE, "L1Map source replay")
    prior = runpy.run_path(str(script))
    with tempfile.TemporaryDirectory() as tmp, (C["ROOT"] / C["TARGET"]).open("rb") as fh:
        objects = args.objects or Path(tmp)
        if not args.objects:
            prior["build"](objects)
        with mmap.mmap(fh.fileno(), 0, access=mmap.ACCESS_READ) as image:
            outputs = generate(root, objects.resolve(), prior, image)
    for name, data in outputs.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((HERE / name).read_bytes() == data, name + " differs")
        print(digest(data), name)


if __name__ == "__main__":
    main()
