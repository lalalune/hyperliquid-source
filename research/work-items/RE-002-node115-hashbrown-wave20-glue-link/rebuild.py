"""Check the remaining drop glue in the Wave 20 B release harness."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import tempfile

PACKET = Path(__file__).resolve().parent
E = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-wave20-enums-link/rebuild.py"))
W, I, J, M, G, Y, S, F, digest, read, require = (
    E[k] for k in ("W", "I", "J", "M", "G", "Y", "S", "F", "digest", "read", "require")
)
T = W["T"]
STAMPS = {
    "vec-cleanup-link": {
        "rebuild.py": "05aa4d405a20bd5b9202cdbec3effbf17b4296dd00cf37309c29f7a21b28ee10",
        "linked-code.bin": "56c9e537ed97d8fafb506123f848a86f8ab7458c7d4447063cd8034a7a6b418c",
        "linked-comparison.json": "9df771dd92cd2cabd971b92bcd2c2588d0aa45b6502cf4ba1b8a571bf37c86a1",
        "finite-code.bin": "7aafaab9600d13cae739033d64f120beb2f265c70db191ddca9d89edcb4d2973",
        "finite-comparison.json": "a3b052acd4a20030da71a8beff9243ee54a16c0d2e166118fa471342a0866c32"
    },
    "drop-loop-link": {
        "rebuild.py": "8fd1d6eb3de6d1569b3109485a8f219df8200de326ec493b802bcd55ec51fef9",
        "linked-code.bin": "eaaebe46f903b35e21f0badc5fc4b8828ec6ce497de243c428a02c541f3ba16d",
        "linked-comparison.json": "52a4c4cf6b08a741a807d4449c93414a07e4ffe61f30c101c969c32acbe57c35",
        "finite-code.bin": "382e9d6c36864fe541a8dc0ec4d5863944f45f4921bd7cc2f2ab4dee6dbba70b",
        "finite-comparison.json": "d432e261098cb2804ae434bce312eaba62ade08bf5ac1592a68305daaee49a4b"
    },
    "deque-cleanup-link": {
        "arc_pair.rs": "1fc62671c5a0b4ef5c241d12d40e1c0dfc985c2e2b7307fb1ea4a9624cd089a6",
        "rebuild.py": "118bd78ed20ef173e81fcfa261c06e284f715129c28065147adc2cd8e32c7ec5",
        "linked-code.bin": "eaf65f94fd9e70d0d0c9b5d035989bf9e8e12e38de26fa813aefd95e2a1ef837",
        "linked-comparison.json": "57001ea25f53f577e1d49f1b080ddb7847ad618ee699092728ae96e80d44be8a",
        "finite-code.bin": "33927f7929f2d47909a09ebc9a8623f808b6a30f78625e1a92a6b74801e5036b",
        "finite-comparison.json": "8b7615a9fda7d0b78bca52a329d08c36ad7277a5a052f45c344848fbb8c3b23f"
    }
}


def load(p, build, profile, raw, rows, facts, compiled):
    deps = build / "x86_64-unknown-linux-gnu" / profile / "deps"
    files = sorted(f for f in sorted(deps.glob("hl_w20_unb_bin-*.rcgu.o"))
                   if f.name.split(".")[1].startswith(("hl_", "core-", "std-", "alloc-")))
    p.symbols, _ = T["objects"](files)
    index = defaultdict(list)
    for name, (obj, t) in p.symbols.items():
        if t["st_info"]["type"] == "STT_FUNC":
            key = digest(obj.get_section(t["st_shndx"]).data())
            index[name.split(".llvm.")[0], key].append((obj, t))
    groups = {}
    for v, r in rows.items():
        if r["profiles"][0] != profile:
            continue
        key = r["source_body_sha256"]
        matches = index[r["source_symbol"].split(".llvm.")[0], key]
        require(len(matches) in (1, 2), "compiler members")
        group, hits = G["section"](p, *matches[0])
        if len(matches) == 2:
            alternate, places = G["section"](p, *matches[1])
            require(alternate[2] == group[2] and hits == places and
                    [(a, b, c) for a, b, c, _ in group[3]] == [(a, b, c) for a, b, c, _ in alternate[3]],
                    "equal duplicate sections")
            facts["duplicates"][v] = [(obj.filename, t.name) for obj, t in matches]
        n, i = r["end"]-v, r["source_offset"]
        require(v in hits and group[2] == raw[i:i+n] and
                [(f["offset"], f["kind"], f["addend"], f["width"]) for f in r["relocations"]] ==
                [(j, k, a, 4) for j, k, a, s in group[3]], "complete section and relocation table")
        G["register"](p, v, group, facts)
        require(p.rows[v]["original_equal"] == r["raw_equal_bytes"], "prior count")
        facts["sources"][v].update(original_offset=i, original_symbol=r["source_symbol"],
                                   profile=profile, candidates=hits)
        groups[v] = compiled[key] = group
    return groups


def originals(args, p, rows, facts):
    pools, candidates = {}, {}
    fixed = {}
    for suffix, count in (("vec-cleanup-link", 151), ("drop-loop-link", 100), ("deque-cleanup-link", 48)):
        files = E["replay"](args, suffix, STAMPS[suffix])
        linked = json.loads(files["linked-comparison.json"])
        finite = json.loads(files["finite-comparison.json"])
        require(finite["witness_report_sha256"] == digest(files["linked-comparison.json"]), "witnesses")
        for name, q in linked["fixed_bindings"].items():
            require(fixed.setdefault(name, q) == q, "runtime slot")
        if suffix == "vec-cleanup-link":
            pools["vec"] = sorted(finite["test_helpers"] + finite["compare_helpers"])
        elif suffix == "drop-loop-link":
            pools["loop"] = sorted(finite["fallback_pool"])
            require(all(set(vs).issubset(pools["loop"]) for vs in linked["stride_pools"].values()),
                    "all stride helpers")
        else:
            require(finite["deque_candidates"] == pools["vec"], "common screened drop functions")
            pools["arc"] = sorted(map(int, finite["arc_candidates"]))
        n = 0
        for r in finite["records"]:
            v = int(r["id"].rsplit("-", 1)[1], 16)
            if v not in rows:
                continue
            off = r["offset"]
            code = files["finite-code.bin"][off:off+r["length"]]
            require(v not in candidates and r["id"] == p.rows[v]["id"] and
                    digest(code) == p.rows[v]["target_body_sha256"] == r["sha256"] and
                    r["source_sha256"] == rows[v]["source_body_sha256"] and
                    code == read(p.text, v, len(code)) and r["wrong_binding_mismatches"], "finite caller")
            candidates[v] = r
            n += 1
        require(n == count, "prior finite cohort " + suffix)
    facts.update(pools=pools, runtime=fixed, prior_finite=candidates)
    facts["inputs"]["finite"] = STAMPS
    return fixed, pools, candidates


def pair(p, args, group, facts, v, r):
    name = "deque-cleanup-link"
    path = args.prior / ("RE-002-node115-wave20-" + name)
    previous = runpy.run_path(str(path / "rebuild.py"))
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        pairs = previous["paired_sections"](root)
        symbol, fields, code = pairs[len(group[2])]
        require(r["source_symbol"] == symbol and code == group[2] and
                [list(f) for f in fields] == r["fields"] and r["single_slot_misses"] > 0,
                "two distinct Arc payloads")
        symbols, _ = T["objects"]([root / "pair.o"])
        alt, hits = G["section"](p, *symbols[symbol])
        require(v in hits and alt[2] == group[2] and r["census_symbol"] == p.rows[v].get(
                "symbol", facts["sources"][v]["original_symbol"]), "same unlinked section")
        facts["pairs"][v] = dict(census=dict(facts["sources"][v]), symbol=symbol, candidates=hits)
        facts["sources"][v].update(name=symbol, member="pair.o", candidates=hits)
        return alt


def nested(p, measured, caller, fixed):
    # Find structured, separate cleanup bodies near a mixed Arc/payload
    # caller. Require repeated deallocation and corroborating unwind edges.
    result = {}
    release = fixed["_rjem_sdallocx"]
    resume = fixed["_Unwind_Resume"]
    panic, = [value for name, value in fixed.items() if "panic_in_cleanup" in name]
    for q, end in p.frames.items():
        if q in measured or abs(q-caller) > 1 << 18 or not 96 <= end-q <= 512:
            continue
        code = read(p.text, q, end-q)
        if code.count(b"\xff\x15") < 3:
            continue
        indirect, calls, tails = defaultdict(list), defaultdict(list), defaultdict(list)
        for ins in p.md.disasm(code, q):
            if ins.mnemonic not in ("call", "jmp"):
                continue
            dest = ins.address + ins.size + int.from_bytes(ins.bytes[-4:], "little", signed=True)
            if ins.size == 6 and ins.bytes[:2] == b"\xff\x15":
                indirect[dest].append(ins.address)
            if ins.size == 5 and ins.bytes[0] in (0xe8, 0xe9):
                (calls if ins.bytes[0] == 0xe8 else tails)[dest].append(ins.address)
        shared = calls.keys() & tails.keys() & p.frames.keys()
        if len(indirect[release]) >= 2 and indirect[panic] and calls[resume] and shared:
            result[q] = dict(length=end-q, sha256=digest(code), frees=indirect[release],
                             panic=indirect[panic], resume=calls[resume],
                             cleanup={t: (calls[t], tails[t]) for t in sorted(shared)})
    require(result, "nested cleanup helpers")
    return result


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], duplicates={}, pairs={})

    def include(r):
        return r["family"] in ("alloc::vec::Vec Drop", "core::ptr::drop_in_place glue") and not E["include"](r)

    rows, raw = W["census"](p, args, facts, include, 304)
    compiled, predicted, controls = {}, {}, set()
    groups = load(p, args.build, "release", raw, rows, facts, compiled)
    require(rows.keys() == groups.keys(), "release templates")
    W["corroborate"](p, args.prior / W["PEER"], W["PRIOR"], facts, compiled, 234)
    fixed, pools, candidates = originals(args, p, rows, facts)
    outside = sorted(rows.keys() - candidates.keys())
    require(outside == [0x3b5f5b0, 0x3da61b0, 0x57a77e0, 0x5a50010, 0x5bcf7d0], "five further callers")
    facts["outside"] = outside
    families = E["families"](p, rows.keys(), facts)
    facts["nested"] = {}
    plans = {}
    for v, group in groups.items():
        r = candidates.get(v)
        if r and r.get("role") == "arc_pair":
            group = groups[v] = pair(p, args, group, facts, v, r)
        obj, t, code, refs = group
        fields, roles, proofs, choices, common = [], {}, {}, {}, {}
        for ref in refs:
            j, k, a, s = ref
            name = s.name or obj.get_section(s["st_shndx"]).name.removeprefix(".text.")
            if r:
                earlier = r["fields"][len(fields)][3]
                require(earlier.split(".llvm.")[0] == name.split(".llvm.")[0],
                        f"compiler name {v:#x} {earlier} {name}")
                name = earlier
            fields.append((j, k, a, name))
            if name in fixed:
                common[name] = fixed[name]
                roles[name], proofs[name] = "import", name
                continue
            if name in choices:
                continue
            roles[name] = "GOT" if k == 9 else "callee"
            if "9drop_slow" in name:
                require(k == 9, "Arc slot")
                pool = pools["arc"]
                proof = dict(pool="arc")
            elif r:
                key = "loop" if "stride" in r else "vec"
                require(k == 4 and r["helper"] == name, f"direct cleanup reference {v:#x} {name} {k}")
                pool = pools[key]
                proof = dict(pool=key)
            else:
                opts, role, proof = J["options"](p, obj, ref, {})
                require(k == 4 and role == "callee", "compiler helper")
                pool = set(opts)
                if E["family"](name) == "tree":
                    pool.update(pools["loop"], pools["vec"], families["tree"])
                    proof = dict(compiler=proof, pools=["loop", "vec", "tree"])
                    if any("9drop_slow" in target.name for _, _, _, target in refs):
                        extra = nested(p, rows, v, fixed)
                        extra = {q: r for q, r in extra.items() if q not in pool}
                        facts["nested"][v] = extra
                        proof["pools"].append("nested")
                        pool.update(extra)
            choices[name] = sorted(pool, key=lambda q: (abs((p.got[q] if k == 9 else q)-v), q))
            proofs[name] = proof
        if r:
            require([list(f) for f in fields] == r["fields"], "finite compiler references")
        plans[v] = fields, common, choices, roles, proofs

    for v, group in groups.items():
        fields, common, choices, roles, proofs = plans[v]
        chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
        (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
        facts["trials"][v] = log
        if v in facts["nested"]:
            helper, = [name for name in chosen if E["family"](name) == "tree"]
            require(chosen[helper] in facts["nested"][v], "mixed payload needs separate cleanup")
            log["without_nested"] = len(choices[helper]) - len(facts["nested"][v])
            log["without_nested_matches"] = 0
        if v in candidates:
            r = candidates[v]
            old = (dict(zip(r["helper"], r["binding"], strict=True)) if r.get("role") == "arc_pair"
                   else {r["helper"]: r["binding"]})
            require(chosen == old, "same complete finite assignment")
        links = []
        for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
            q = chosen[name] if name in chosen else common[name]
            link = F["field"](ref, roles[name], q, proofs[name])
            if name in choices:
                link["basis"] = "whole-body trial"
                controls.add((v, j, next(t for t in choices[name] if t != q)))
                if k == 4 and q in groups:
                    facts["internal"].append(dict(caller=v, offset=j, target=q, reference=name,
                                                  callee=rows[q]["source_symbol"]))
            controls.add((v, j, q+8))
            links.append(link)
        predicted[v] = links, []
    require(len(facts["pairs"]) == 4 and len(facts["duplicates"]) == 5, "alternate and duplicate layouts")
    return G["finish"](p, compiled, predicted, facts, controls)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
