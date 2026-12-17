"""Resolve forwarder cleanup variants while preserving first-party registrations."""
import argparse
import json
from pathlib import Path
import runpy
import struct

PACKET = Path(__file__).resolve().parent
U = runpy.run_path(str(PACKET.parent / "RE-002-node115-hashbrown-hyper-body-link/rebuild.py"))
I, M, G, F, S, J, A, T, digest, read, require = (
    U[k] for k in ("I", "M", "G", "F", "S", "J", "A", "T", "digest", "read", "require")
)
TRANSPORT = "525918fc5ae13f4e198c8e1923970a24dd7a7a7281b35c58e8ccec2a42f3b888"
RECEIVER = "_ZN82_$LT$futures_channel..mpsc..Receiver$LT$T$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop17h"


def methods(p, root, group):
    from io import BytesIO
    from elftools.elf.elffile import ELFFile
    results = {}
    required = set()
    for j, k, a, s in group[3]:
        if j not in (93, 564, 650):
            continue
        x, y, hits = p.function(group[0], s)
        method, sites = G["section"](p, x, y)
        require(hits == sites, "sibling FDEs")
        results[j] = (method, hits)
        for _, _, _, t in method[3]:
            if not isinstance(t["st_shndx"], int) and t.name not in p.symbols and t.name not in p.imports:
                required.add(t.name)
    if required:
        for path in sorted(root.glob("**/deps/*.rcgu.o")):
            data = path.read_bytes()
            if not data.startswith(b"\x7fELF") or not any(n.encode() in data for n in required):
                continue
            obj = ELFFile(BytesIO(data))
            obj.filename = path.name
            for t in obj.get_section_by_name(".symtab").iter_symbols():
                if isinstance(t["st_shndx"], int) and t.name in required:
                    p.symbols[t.name] = obj, t
    return results


def opaque_slot(p, facts):
    """Use the three previously verified, separate OpaqueStreamRef calls."""
    archive = Path(T["PACKET"])
    raw = (archive / "linked-comparison.json").read_bytes()
    linked = (archive / "linked-code.bin").read_bytes()
    require(digest(raw) == TRANSPORT and json.loads(raw)["target_sha256"] == S["TARGET"],
            "separate OpaqueStreamRef evidence")
    candidates = {}
    for row in json.loads(raw)["records"]:
        for field in row["fields"]:
            if "OpaqueStreamRef" not in field["name"]:
                continue
            v = int(row["id"].rsplit("-", 1)[1], 16)
            start, n = row["offset"], row["length"]
            q = field["destination"]
            code = read(p.text, v, n)
            require(v not in p.rows and p.frames[v] == v+n and digest(code) == row["linked_sha256"] and
                    code == linked[start:start+n] and q in p.got and p.got[q] in p.frames and
                    field["kind"] == 9 and field["addend"] == -4 and
                    v+field["offset"]+4+struct.unpack_from("<i", code, field["offset"])[0] == q,
                    "outside GOT caller")
            candidates[v] = q
    require(len(candidates) == 3 and len(set(candidates.values())) == 1, "common outside slot")
    facts.update(transport=TRANSPORT, opaque=candidates)
    return next(iter(candidates.values()))


def receiver_pool(p, facts):
    anchors = {q for q, row in p.reg.items() if RECEIVER in row["label"]}
    for q in anchors:
        r = p.reg[q]
        require(q not in p.rows and p.frames[q] == r["end"] and
                digest(read(p.text, q, r["end"]-q)) == r["target_body_sha256"], "registered receiver")
    order = sorted(p.frames)
    rank = {q: i for i, q in enumerate(order)}
    adjacent = {order[i] for q in anchors for i in range(max(0, rank[q]-4), min(len(order), rank[q]+5))}
    heads = {read(p.text, q, 8) for q in anchors}
    slots = {p.imports["syscall"], p.imports["sched_yield"]}
    evidence = {}
    for q in sorted(adjacent-anchors-p.rows.keys()):
        n = p.frames[q]-q
        if not 512 <= n <= 2048 or read(p.text, q, 8) not in heads:
            continue
        code = read(p.text, q, n)
        edges, indirect = {}, {}
        insns = {ins.address: ins for ins in p.md.disasm(code, q)}
        for ins in insns.values():
            if ins.size == 6 and ins.bytes[:2] == b"\xff\x15":
                t = ins.address+6+struct.unpack_from("<i", ins.bytes, 2)[0]
                if t in slots:
                    edges[t] = ins.address
            if ins.size != 7 or ins.bytes[:3] != b"\x48\x8b\x1d":
                continue
            t = ins.address+7+struct.unpack_from("<i", ins.bytes, 3)[0]
            if t not in slots:
                continue
            # A hoisted GOT load can precede a forward branch to the
            # polling loop. Check the backward edge to the register call.
            jump = insns.get(ins.address+7)
            if not jump or jump.bytes[0] != 0xeb:
                continue
            loop = jump.address+2+struct.unpack_from("<b", jump.bytes, 1)[0]
            call = insns.get(loop-2)
            if not call or call.bytes != b"\xff\xd3" or not jump.address < call.address:
                continue
            pc = loop
            while pc in insns and pc < loop+96:
                item = insns[pc]
                if item.bytes[0] == 0x75 and pc+2+struct.unpack_from("<b", item.bytes, 1)[0] == call.address:
                    indirect[t] = dict(load=ins.address, loop=loop, branch=pc, call=call.address)
                    break
                if item.mnemonic not in ("mov", "test", "cmp", "jne", "je") or "bx" in item.op_str:
                    break
                pc += item.size
        if edges.keys() | indirect.keys() == slots:
            evidence[q] = dict(calls=edges, indirect=indirect, sha256=digest(code))
    facts.update(receiver_methods=sorted(anchors), receiver_neighbors=evidence)
    return anchors | evidence.keys()


def bindings(p, group, table, slot, methods, release):
    obj, _, _, refs = group
    fields, common, choices, labels, proof = [], {}, {}, {}, {}
    for ref in refs:
        j, k, a, s = ref
        name = s.name or obj.get_section(s["st_shndx"]).name
        if "OpaqueStreamRef" in name and k == 9:
            x, y = p.resolve(obj, s)
            sec = x.get_section(y["st_shndx"])
            pool, role, why = [slot], "GOT", dict(compiler=digest(sec.data()), outside=p.got[slot])
        else:
            pool, role, why = J["options"](p, obj, ref, table)
            extra = methods if name.startswith(RECEIVER) else release if "9drop_slow" in name else None
            if extra:
                why = dict(compiler=why, original=list(pool))
                pool = list(pool)+sorted(extra-set(pool))
        fields.append((j, k, a, name))
        labels[name], proof[name] = role, why
        if len(pool) == 1:
            require(common.setdefault(name, pool[0]) == pool[0], "single binding")
        else:
            require(pool and choices.setdefault(name, pool) == pool, "complete consistent options")
    return common, choices, fields, labels, proof


def compare(args):
    p = S["Placement"](args.build)
    facts = M["registry"](p, args)
    h = U["PRIMARY"]
    facts.update(finite_only=[], first_exact=[], fixed_only=[], internal=[], aliases={}, matches={},
                 inputs={h: U["FILES"][h]}, groups={})
    for name, value in U["FILES"][h].items():
        path = args.prior / A["W20"] / "harness" / h / name
        require(digest(path.read_bytes()) == value, "compiler probe source")
    for name in ("memcmp", "syscall", "sched_yield"):
        M["U"]["Q"]["global_slot"](p, name)
    table = J["locations"](p)
    outer, _ = U["members"](p, args.build / h, U["BODY"], facts)
    members = methods(p, args.build / h, outer)
    claims, docs = U["ownership"](args, members, facts)
    compiled, controls, predicted = {}, set(), {}
    for key, (group, sites) in members.items():
        require(len(sites) == {93: 24, 564: 27, 650: 22}[key], "compiler helper cohort")
        facts["groups"][key] = sites
        compiled[digest(group[2])] = group
        for v in sites:
            G["register"](p, v, group, facts, identifier=claims[v]["id"], dependency=None)
    slot = opaque_slot(p, facts)
    mpsc = receiver_pool(p, facts)
    release = T["pools"](p, args, facts)["9drop_slow"]
    direct = set(facts["receiver_methods"]) | {
        q for q, r in facts["receiver_neighbors"].items() if len(r["calls"]) == 2
    }
    facts["direct_misses"] = {}
    for group, sites in members.values():
        common, choices, fields, labels, support = bindings(p, group, table, slot, mpsc, release)
        for v in sites:
            if any(name.startswith(RECEIVER) for name in choices):
                first = {name: [q for q in pool if q in direct] if name.startswith(RECEIVER) else pool
                         for name, pool in choices.items()}
                try:
                    I["solve"](v, group[2], fields, common, first, read(p.text, v, len(group[2])))
                except ValueError as error:
                    require(str(error).startswith(("tied scores at", "no solution at")), "direct-only screen")
                    facts["direct_misses"][v] = str(error)
            chosen, log = I["solve"](v, group[2], fields, common, choices, read(p.text, v, len(group[2])))
            if not choices:
                facts["fixed_only"].append(v)
            else:
                (facts["finite_only"] if log["baseline_bits"] else facts["first_exact"]).append(v)
            facts["trials"][v] = dict(log, ordered=choices)
            links = []
            for ref, (j, k, a, name) in zip(group[3], fields, strict=True):
                q = chosen[name] if name in chosen else common[name]
                link = F["field"](ref, labels[name], q, support[name])
                if name in choices:
                    link["basis"] = "first" if not log["baseline_bits"] else "whole-body trial"
                    controls.add((v, j, next(t for t in choices[name] if t != q)))
                controls.add((v, j, q+8))
                links.append(link)
            predicted[v] = links, []
    return U["confirm_owners"](G["finish"](p, compiled, predicted, facts, controls), claims, docs)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("registry", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--claims", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in compare(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift " + name)
        print(f"{digest(data)}  {name}")
