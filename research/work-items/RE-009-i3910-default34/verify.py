"""Offline checks from the repository root. No executable under study runs."""
import argparse
from copy import deepcopy
import json
from pathlib import Path
import sys

from compiler import (CALLBACK, HERE, INDIRECT, INIT, INNER, LINK, OBJECT, ONCE, OUTER, SHIM,
                      STATIC, TABLES, compare_data, compare_native, compare_prediction,
                      compiled, dump, f, paired, require, sha)
import paths


def protocol(b, fault=""):
    """Owner and waiting flag. Collapse unchanged observations, retries and waits."""
    g = f.Flow(b, ONCE)

    def imm(k):
        return g.ins[ONCE+k].operands[1].imm

    low, queued, running, poison, ready = map(imm, (0x4F, 0x54, 0x40, 0x1EF, 0xDE))
    init = int.from_bytes(b.read(".data", paths.CELL+8, 4), "little")
    initial = (init, "absent")
    pending, seen, edges = [initial], set(), set()
    while pending:
        before = pending.pop()
        if before in seen:
            continue
        seen.add(before)
        state, stage = before

        def move(what, n, s):
            after = (n, s)
            edges.add((before, what, after))
            pending.append(after)

        if state & low in (init, poison):
            require(stage == "absent", "stale retry")
            if state == init or fault != "permanent":
                move("claim", (state & queued) | running, "building")
        elif state & low == running:
            if not state & queued:
                move("enqueue", state | queued, stage)
            if stage == "building":
                move("write_pointer", state, "stored")
                move("propagating_unwind", poison, "absent")
                if fault == "early":
                    move("publish", ready, "building")
            else:
                require(stage == "stored", "unknown payload")
                move("publish", ready, "stored")
        else:
            require(state == ready and stage == "stored", "ready without published payload")
    require({s for s, _ in seen} == {0, 1, 2, 3, 5}, "word domain")
    require(any(s == (2, "absent") and a == "claim" for s, a, _ in edges), "retry after poison")
    return dict(states=sorted(seen), edges=sorted(edges))


def clone_limit():
    mask, sign = (1 << 64)-1, 1 << 63
    samples = {}
    for x in (0, 1, 2, sign-2, sign-1, sign, sign+1, mask-1, mask):
        after = (x+1) & mask
        overflow = x == sign-1
        taken = after == 0 or (bool(after & sign) != overflow)
        require(taken == (x >= sign), "JLE signed limit")
        samples[hex(x)] = "ud2" if taken else "continue"
    return samples


def controls(b, e, proof, link):
    checks = []

    def reject(label, fn, message=None):
        try:
            fn()
        except ValueError as exc:
            require(message is None or message in str(exc), label + " unexpected failure")
            checks.append(label)
            return
        raise ValueError(f"accepted {label}")

    file = b.read(".data.rel.ro", OUTER, 40)
    for bit in range(320):
        changed = bytearray(file)
        changed[bit//8] ^= 1 << (bit % 8)
        try:
            compare_prediction(proof, changed, b.rela)
        except ValueError:
            continue
        raise ValueError(f"accepted bit {bit}")
    for off in (24, 32):
        q = deepcopy(proof)
        q["relocations"][(off-24)//8]["addend"] += 1
        reject(f"wrong relative addend +{off}", lambda: compare_prediction(q, file, b.rela), "relocation")
    reject("missing RELATIVE", lambda: compare_prediction(
        {**proof, "relocations": proof["relocations"][:1]}, file, b.rela), "every dynamic")
    reject("permanent poison", lambda: protocol(b, "permanent"), "retry")
    reject("early publication", lambda: protocol(b, "early"), "ready without")
    bad = deepcopy(link)
    bad["functions"][3]["frame"]["lsda"] = None
    reject("missing outer LSDA", lambda: paired(b, e, bad), "LSDA")
    bad = deepcopy(link)
    slot = bad["tables"][0][0]
    for row in bad["slots"]:
        if row[0] == slot+32:
            row[1] = bad["functions"][2]["start"]
    reject("call shim in place of closure", lambda: paired(b, e, bad), "method")
    bad = deepcopy(link)
    bad["cell"][-1] = bytes(16).hex()
    reject("initial ready with null", lambda: paired(b, e, bad), "DEFAULT")
    q = [dict(offset=i*8, width=8, kind=8, addend=v) for i, v in enumerate(TABLES[STATIC])]
    reject("all-RELATIVE Bytes table", lambda: compare_data(
        e.section(28), b.read(".data.rel.ro", STATIC, 40), q, b.rela, STATIC), "No comparable")
    return dict(rejected_file_bits=320, rejected_cases=checks)


def addition(report, payload):
    base = "research/work-items/RE-009-i3910-default34/"
    compiler, data = base+"compiler.bin", base+"records.json"
    p = report["outer"]
    fingerprint = sha(bytes.fromhex(p["raw"]))
    window = dict(id="node115-storage-default-once-6487598", target="node115",
                  component="foundation", dependency="rust-std",
                  label="OnceLock<Bytecode> forced initializer vtable used by persisted code decoding",
                  section=".data.rel.ro", address=p["start"], size=40,
                  target_body_sha256=fingerprint, evidence=data,
                  source=dict(path=compiler, encoding="binary", offset=p["compiler_offset"],
                              length=40, body_sha256=fingerprint),
                  source_kind="rustc 1.95.0 ThinLTO compiled .o vtable and independently predicted RELATIVE entries",
                  boundary_basis="One complete compiler section with two absolute relocations. "
                                 "The decoder selects the adapter. Text alone places both method addends.",
                  relocations=dict(path=data, pointer=["outer", "relocations"]))
    return dict(windows=[], data_windows=[window], evidence_sha256={compiler: OBJECT, data: sha(payload)})


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("--build", type=Path, help="output of build.sh")
    ap.add_argument("--export", type=Path, help="save a fresh records.json here")
    ap.add_argument("--addition", type=Path, help="write a proposed one-row shard")
    args = ap.parse_args()
    for line in (HERE / "INPUTS.sha256").read_text().splitlines():
        digest, path = line.split("  ")
        require(sha(Path(path).read_bytes()) == digest, "input drift " + path)
    if args.build:
        compare_native(args.build)
    b = f.Binary(json.loads((INDIRECT / "inputs.json").read_text()))
    e, proof = compiled(b)
    link = json.loads((HERE / "link.json").read_text())
    graph = paired(b, e, link)
    report = dict(target_sha256=f.u.SHA256, compiler_sha256=OBJECT, link_sha256=LINK, outer=proof,
                  comparison=graph, inherited=paths.prior(b), decoder=paths.decoder(b),
                  adapters=[paths.adapter(b, pc) for pc in (INIT, INNER)], once=paths.once(b),
                  construction=paths.packed(b), cleanup=paths.cleanup(b), protocol=protocol(b),
                  clone_checks=clone_limit(), controls=controls(b, e, proof, link))
    frames = graph["frames"]
    payload = dump(report)
    if args.export:
        args.export.mkdir(parents=True, exist_ok=True)
        (args.export / "records.json").write_bytes(payload)
    else:
        require(payload == (HERE / "records.json").read_bytes(), "replay mismatch")
    if args.addition:
        args.addition.write_bytes(dump(addition(report, payload)))
    print("Python", sys.version.split()[0], "Capstone", f.cs.__version__, "node #115", f.u.SHA256)
    print("DEFAULT accesses 2. Forced callbacks 2. Linked slots", len(graph["slots"]))
    print("Compared FDEs", len(frames), "bytes", sum(r["size"] for r in frames),
          "linked raw", sum(r["linked_equal"] for r in frames),
          "outside PC-relative fields", sum(r["outside"] for r in frames))
    print("Outer callback references", sum(k.startswith(hex(CALLBACK)+"+") for k in graph["linked_edges"]),
          "of 16. Allocator ABI and unwind import remain separate.")
    print("Outer vtable 40/40 raw, 24 direct, 2 independently predicted RELATIVE entries",
          hex(SHIM), hex(CALLBACK))
    print("Model states", len(report["protocol"]["states"]), "changing edges", len(report["protocol"]["edges"]))
    print("Rejected 320 table bit flips and", len(report["controls"]["rejected_cases"]), "other controls")
    print("records.json", sha(payload))


if __name__ == "__main__":
    main()
