"""Finite driftsort_main trials from independently decoded recursive sort pairs."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import runpy
import tempfile

HERE = Path(__file__).resolve().parent
R = runpy.run_path(str(HERE.parent / "RE-002-node115-sort-reverse-link/rebuild.py"))
S, V, A, C, digest, require = (R[k] for k in ("S", "V", "A", "C", "digest", "require"))
U = runpy.run_path(str(HERE.parent / "RE-002-node115-sysroot-call-link/rebuild.py"))
MAIN = "_ZN4core5slice4sort6stable14driftsort_main17h"


def scan(slots, frames, body, fixed, measured):
    """Find reciprocal direct and indirect calls before reading any driftsort_main body."""
    result = {}
    for va, entries in slots.items():
        if len(entries) != 1 or va not in frames or va in measured or not 400 <= frames[va] - va <= 10000:
            continue
        raw = body(va)
        slot, = entries
        indirect = {R["edge"](raw[i + 2:i + 6], va + i + 2) for i in range(len(raw) - 5)
                    if raw[i:i + 2] == b"\xff\x15"}
        if not {slot, fixed[R["FMT"]], fixed[R["INDEX"]]} <= indirect:
            continue
        for i in range(len(raw) - 4):
            if raw[i] != 0xe8:
                continue
            candidate = R["edge"](raw[i + 1:i + 5], va + i + 1)
            if candidate == va or candidate in measured or candidate not in frames:
                continue
            if frames[candidate] - candidate < 400:
                continue
            other = body(candidate)
            hits = [pos for pos in range(len(other) - 5) if other[pos:pos + 2] == b"\xff\x15"
                    and R["edge"](other[pos + 2:pos + 6], candidate + pos + 2) == slot]
            if len(hits) == 4:
                require(candidate not in result, "multiple quicksort witnesses")
                result[candidate] = va, slot
    require(len(set(v for v, _ in result.values())) == len(result) == 743, "pair count")
    return dict(sorted(result.items()))


def disassemble(starts, body, tmp):
    """Batch input to objdump, require exact instruction boundaries at every FDE."""
    starts = sorted(starts)
    for first in range(0, len(starts), 64):
        addresses = starts[first:first + 64]
        blob = b"".join(body(v) for v in addresses)
        stream = R["decode"](tmp / "witnesses.bin", 0, blob)
        offset = 0
        for va in addresses:
            end = offset + len(body(va))
            calls, indirect, data = defaultdict(list), defaultdict(list), []
            at = offset
            while at < end:
                pos, ins, op = next(stream)
                require(pos == at and pos + len(ins) <= end, "instruction crosses FDE")
                pc = va + pos - offset
                if op.startswith("call") and len(ins) == 5 and ins[0] == 0xe8:
                    calls[R["edge"](ins[1:], pc + 1)].append(pc)
                if op.startswith("call") and len(ins) == 6 and ins[:2] == b"\xff\x15":
                    indirect[R["edge"](ins[2:], pc + 2)].append(pc)
                if op.startswith("lea") and len(ins) == 7 and ins[1] == 0x8d and ins[2] & 0xc7 == 5:
                    data.append((pc, R["edge"](ins[3:], pc + 3)))
                at += len(ins)
            offset = end
            yield va, (calls, indirect, data)
        require(next(stream, None) is None, "overlong disassembly")


def verified(node, slots, frames, body, fixed, measured):
    candidates = scan(slots, frames, body, fixed, measured)
    _, _, _, locations, _, _ = C["load_node115_elf"](node)
    with tempfile.TemporaryDirectory() as tmp:
        starts = set(candidates) | {q for q, _ in candidates.values()}
        require(len(starts) == len(candidates) * 2 and not starts & measured, "pair overlap")
        decoded = dict(disassemble(starts, body, Path(tmp)))
    pairs = {}
    for v, (q, slot) in candidates.items():
        calls, indirect, data = decoded[q]
        reverse, = calls[v]
        recursive, = indirect[slot]
        panic, = indirect[fixed[R["FMT"]]]
        index, = indirect[fixed[R["INDEX"]]]
        records = [(pc, ptr, locations[ptr]) for pc, ptr in data if ptr in locations]
        source = [t for t in records if t[2].startswith(R["PATH"] + ":")]
        require([t[2] for t in source] == [R["PATH"] + ":77", R["PATH"] + ":71"]
                and source[0][0] < panic < source[1][0] < index, "quicksort exits")
        forward = decoded[v][1][slot]
        require(len(forward) == 4, "drift reciprocal calls")
        pairs[v] = dict(length=len(body(v)), sha256=digest(body(v)), calls=forward,
                        quicksort=q, quicksort_length=len(body(q)), quicksort_sha256=digest(body(q)),
                        slot=slot, reverse=reverse, recursive=recursive, panic=panic, index=index,
                        source_locations=records)
    return pairs


def templates(deps, rows):
    result = {}
    for p in sorted(deps.glob("*hl_w12_coll*.rcgu.o.rcgu.o")):
        obj = p.read_bytes()
        if not obj.startswith(b"\x7fELF") or b"4core5slice4sort6stable" not in obj:
            continue
        funcs = [(S["symbol_name"](n), raw, fields)
                 for names, raw, fields in C["object_functions_xindex"](obj) for n in names
                 if n.startswith((MAIN, S["DRIFT"]))]
        named = A["names_by_function"](obj, {n for n, *_ in funcs})
        local = R["local_sections"](obj, {n for n, fs in named.items() if any(not f[3] for f in fs)})
        for n, code, fields in funcs:
            if n not in named:
                continue
            fs = [(pos, kind, add, ref or local[n, pos]) for pos, kind, add, ref in named[n]]
            require([f[:3] for f in fs] == sorted(fields) and n not in result, "source geometry")
            result[n] = code, fs
    for r in rows:
        raw, fs = result[r["source_symbol"]]
        require(digest(raw) == r["source_body_sha256"], "original section hash")
        S["check_template"](r, raw, fs)
    return result


def generate(deps, cc):
    node = S["NODE"].read_bytes()
    require(digest(node) == S["TARGET"], "node #115")
    source = (A["COLL"] / "census.json").read_bytes()
    rows = [r for r in json.loads(source)["windows"] if r["source_symbol"].startswith(MAIN)]
    require(len(rows) == 464, "driftsort_main scope")
    sections = templates(deps, rows)
    wrapper = A["rallocx_wrapper"](deps, cc)
    fixed, helpers, slots, frames, body, read = V["target"](node, wrapper)
    fixed.update(R["panic_bindings"](slots, read))
    pairs = verified(node, slots, frames, body, fixed, {r["start"] for r in rows})
    aliases = defaultdict(list)
    for name, (raw, fs) in sections.items():
        if name.startswith(MAIN):
            key = tuple((p, k, a, "drift" if n.startswith(S["DRIFT"]) else n) for p, k, a, n in fs)
            aliases[raw, key].append(name)
    records, excluded, archive = [], [], bytearray()
    for r in sorted(rows, key=lambda t: t["start"]):
        va, name = r["start"], r["source_symbol"]
        raw, fields = sections[name]
        drift, = [n for _, _, _, n in fields if n.startswith(S["DRIFT"])]
        extras = {n for _, _, _, n in fields if n != drift and n not in fixed}
        if extras:
            excluded.append(dict(id=r["id"], unresolved=sorted(extras)))
            continue
        for pos, k, a, n in fields:
            require(k == (4 if n in (drift, "_Unwind_Resume") else 9) and a == -4
                    and raw[pos:pos + 4] == bytes(4), "Rust relocation")
        options = [v for v in pairs if abs(v - va) < 1 << 24]
        require(len(options) > 1, "finite candidate set")

        def link(addr, binding=fixed["_rjem_malloc"]):
            return U["place"](raw, fields, va, {**fixed, drift: addr, "_rjem_malloc": binding})

        trials = {link(v): v for v in options}
        target = read(r)
        require(len(trials) == len(options) and target in trials, "no unique trial " + r["id"])
        value = trials[target]
        code = link(value)
        wrong = next(v for v in options if v != value)
        control, alloc = link(wrong), link(value, fixed["memcmp"])
        before = sum(a == b for a, b in zip(raw, target))
        require(code == target and control != target and alloc != target and before == r["raw_equal_bytes"],
                "full comparison or control")
        # Extra callee tests do not affect the finite caller selection.
        key = tuple((p, k, a, "drift" if n == drift else n) for p, k, a, n in fields)
        compatible = {}
        for alias in sorted(aliases[raw, key]):
            sym, = [n for _, _, _, n in sections[alias][1] if n.startswith(S["DRIFT"])]
            if sym not in sections:
                continue
            helper, refs = sections[sym]
            quick = {n for _, _, _, n in refs if n.startswith(S["QUICK"])}
            if len(quick) != 1 or any(n not in fixed and n not in quick for _, _, _, n in refs):
                continue
            q, = quick
            hypothesis = U["place"](helper, refs, value, {**fixed, q: pairs[value]["slot"]})
            if hypothesis == body(value):
                compatible[alias] = dict(drift=sym, quicksort=q, source_sha256=digest(helper))
        records.append(dict(id=r["id"], dependency=r["dependency"], source_symbol=name,
                            strict_match=name in compatible, alias_matches=compatible,
                            source_sha256=digest(raw), fields=fields, binding=value, candidates=len(trials),
                            offset=len(archive), length=len(code), sha256=digest(code),
                            before_raw_equal_bytes=before, wrong_binding=wrong,
                            wrong_binding_mismatches=sum(a != b for a, b in zip(control, target)),
                            wrong_allocator_mismatches=sum(a != b for a, b in zip(alloc, target))))
        archive.extend(code)
    require((len(records), len(excluded)) == (220, 244), "complete basic group")
    report = dict(target_sha256=S["TARGET"], census_sha256=digest(source), linked_sha256=digest(archive),
                  bytes=len(archive), raw_equal_before=sum(r["before_raw_equal_bytes"] for r in records),
                  fixed_bindings=fixed, allocator_helpers=helpers, wrapper_sha256=digest(wrapper),
                  sort_pairs=pairs, excluded=excluded, records=records)
    return {"finite-code.bin": bytes(archive),
            "finite-comparison.json": (json.dumps(report, indent=2, sort_keys=True) + "\n").encode()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deps", type=Path, help="saved collection census build artifacts")
    parser.add_argument("--cc", default="gcc")
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        deps = args.deps or C["rebuild_harness"](Path(tmp))
        result = generate(deps.resolve(), args.cc)
    for name, raw in result.items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(raw)
        else:
            require((HERE / name).read_bytes() == raw, f"{name} differs")
        print(digest(raw), name)


if __name__ == "__main__":
    main()
