"""Place the last two Wave 21 IndexMap drops via independent cleanup paths."""
import argparse
from bisect import bisect_right
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
W = runpy.run_path(str(PACKET.parent / "RE-002-node115-indexmap-wave21-drop-link/rebuild.py"))
I, Q, J, R, S, T, F, digest, fields, read, require = (
    W[k] for k in ("I", "Q", "J", "R", "S", "T", "F", "digest", "fields", "read", "require")
)


def instructions(p, v):
    require(v in p.frames and v not in p.rows, "outside FDE")
    return list(p.md.disasm(read(p.text, v, p.frames[v]-v), v))


def recursive(p, code):
    # Find the outside tail call to one of the two measured functions.
    i = -1
    sites = []
    while (i := code.find(b"\xe9", i+1)) >= 0 and i+5 <= len(code):
        site = p.text["sh_addr"]+i
        dst = site+5+struct.unpack_from("<i", code, i+1)[0]
        if dst not in p.rows:
            continue
        fn = p.starts[bisect_right(p.starts, site)-1]
        if site+5 <= p.frames[fn] and any(j.address == site and j.mnemonic == "jmp" and
                                        j.op_str == hex(dst) for j in instructions(p, fn)):
            sites.append((site, fn, dst))
    (site, fn, dst), = sites
    recursive_calls = [i.address for i in instructions(p, fn) if i.mnemonic == "call" and i.op_str == hex(fn)]
    require(len(recursive_calls) == 2, "self-recursive caller")
    users = Q["H"]["outside"](p, {fn})
    twice = {v for _, v, _ in users if v != fn and sum(q == v for _, q, _ in users) == 2}
    parents = Q["H"]["outside"](p, twice)
    candidates = {v for _, v, _ in parents if len({t for _, u, t in parents if u == v}) >= 2}
    vectors = {}
    for v in sorted(candidates):
        ins = instructions(p, v)
        scales = [i.address for i in ins if i.mnemonic == "imul" and i.op_str == "rsi, rax, 0x68"]
        steps = [i.address for i in ins if i.mnemonic == "add" and i.op_str.endswith(", 0x68")]
        if len(scales) == 2 and steps:
            vectors[v] = dict(scales=scales, steps=steps, calls=[q for q in parents if q[1] == v])
    chosen, = vectors
    return dst, dict(site=site, caller=fn, self_calls=recursive_calls, double_users=sorted(twice),
                     candidates=sorted(candidates), vectors=vectors, selected=chosen, width=104)


def aggregate(p):
    sites = Q["H"]["outside"](p, set(p.rows))
    proof, selected = [], []
    for site, fn, v in sites:
        ins = instructions(p, fn)
        calls = {i.address: int(i.op_str, 16) for i in ins if i.mnemonic == "call" and i.op_str.startswith("0x")}
        idx, = [j for j, i in enumerate(ins) if i.address == site]
        require(ins[idx-1].mnemonic == "lea" and ins[idx-1].op_str == "rdi, [rbx + 0x38]", "cleanup field")
        load, = [i.address for i in ins if i.mnemonic == "lea" and i.op_str == "r15, [rbx + 0x38]"]
        prior = [(i.address, calls[j.address]) for i, j in zip(ins, ins[1:]) if load < i.address < site and
                 i.mnemonic == "mov" and i.op_str == "rdi, r15" and j.address in calls]
        helper, = {q for _, q in prior}
        require(len(prior) == 2 and calls[site] == v, "matching earlier releases")
        body = instructions(p, helper)
        require(sum(i.op_str.endswith("+ 0xa0]") for i in body if i.mnemonic == "lea") == 2 and
                sum(i.op_str == "rax, 5" for i in body if i.mnemonic == "shl") == 2 and
                sum(i.op_str == "rsi, [rax + rax*4]" for i in body if i.mnemonic == "lea") == 2,
                "two 160-byte strides and release calculations")
        selected.append((v, helper))
        proof.append(dict(caller=fn, load=load, prior=prior, site=site))
    (v, helper), = set(selected)
    require(len(proof) == 2, "two aggregate users")
    return v, dict(callers=proof, selected=helper, width=160)

def compare(args):
    p = S["Placement"](args.build)
    reg, programs, facts = W["prepare"](p, args, lambda w: "drop_in_place" in w["source_symbol"] and
                                         w["bytes"] == 147 and w["harness_program"] == "hl_w21_ihb_bin_mix_t")
    require(len(p.rows) == 2, "two partial maps")
    group, = W["compiler"](p, args, programs, facts)
    p.starts = sorted(p.frames)
    code = bytearray(p.text.data())
    for v in p.rows:
        code[v-p.text["sh_addr"]:p.frames[v]-p.text["sh_addr"]] = bytes(p.frames[v]-v)
    plans = dict([recursive(p, code), aggregate(p)])
    require(set(plans) == set(p.rows), "both paths")
    labels, _, _ = S["external_refs"](p.text, p.rows, set())
    locations = I["locations"](p)
    alternatives, predicted, compiled = set(), {}, {}
    for v, (obj, t, raw, refs) in sorted(group.items()):
        compiled[digest(raw)] = obj, t, raw, refs
        anchor = facts["witnesses"][v] = W["witness"](p, labels, locations, v, R["RAW"])
        links = []
        for ref in refs:
            j, k, a, s = ref
            choices = []
            if s.name in p.imports or "panicking" in s.name:
                f = R["static_link"](p, obj, ref, {})
            elif k == 4:
                x, y = p.resolve(obj, s)
                sec = x.get_section(y["st_shndx"])
                require("drop_in_place" in sec.name and len(sec.data()) == 249 and
                        sum(i.mnemonic == "imul" and i.op_str.endswith(", 0x70")
                            for i in p.md.disasm(sec.data(), 0)) == 2, "compiler vector")
                choices = [q["selected"] for q in plans.values()]
                helper = plans[v]["selected"]
                f = F["field"](ref, "vector", helper, dict(compiler=digest(sec.data()), compiler_stride=112,
                                size=p.frames[helper]-helper, observed_stride=plans[v]["width"]))
                f["basis"] = "outside"
            else:
                path, line, col = S["R"]["source_location"](*p.resolve(obj, s))
                require(k == 2 and path.endswith(R["RAW"]), "raw descriptor")
                choices = [q for q, tag in locations.items() if tag == (R["RAW"], line, col)]
                addr = min(choices, key=lambda q: abs(q-anchor["descriptor"]))
                f = F["field"](ref, "location", addr, R["display"]((R["RAW"], line, col)))
                f["basis"] = "nearest"
            alternatives.update((v, j, q) for q in choices if q != f["destination"])
            links.append(f)
        predicted[v] = links, []
    facts["paths"] = plans
    return Q["finish"](p, compiled, predicted, facts, alternatives)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("wave", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
