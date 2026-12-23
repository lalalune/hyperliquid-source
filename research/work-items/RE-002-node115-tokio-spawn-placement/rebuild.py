"""RE-002 #11389. Predict Tokio scheduler and cleanup placements with all nine spawns absent."""
import argparse
from collections import defaultdict
from io import BytesIO
import json
from pathlib import Path
import runpy
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
DROPS = HERE.parent / "RE-002-node115-tokio-worker-drops"
q = SimpleNamespace(**runpy.run_path(str(DROPS / "rebuild.py")))
p, check, digest, i32 = q.p, q.check, q.digest, q.bytes_at
# VA, emitted size, predecessor pool offset. No predecessor references are inputs.
ROWS = {0x15C94A0: (511, 0), 0x15C96A0: (537, 0), 0x15C98C0: (537, 537),
        0x15C9D40: (872, 0), 0x15CA0B0: (537, 1074), 0x15CA2D0: (663, 1611),
        0x15CA570: (537, 2274), 0x15CAC30: (663, 1611), 0x15CAED0: (537, 1074)}


CALLERS = {0x15C94A0: (0x15D6730, 772), 0x15C96A0: (0x15E1F20, 147),
           0x15C98C0: (0x15D63C0, 455), 0x15C9D40: (0x15ECCB0, 485),
           0x15CA0B0: (0x15EC6E0, 372), 0x15CA2D0: (0x15D6730, 1189),
           0x15CA570: (0x15D60B0, 216), 0x15CAC30: (0x15E2510, 240),
           0x15CAED0: (0x15ECCB0, 368)}


def compile_probes(build):
    with TemporaryDirectory() as tmp:
        _, sizes = p.compile_probe(build, Path(tmp))
    with TemporaryDirectory() as tmp:
        units, _, _ = q.compile_units(build, Path(tmp))
    spawns = [u for s, u in units.items() if s.startswith(p.SPAWN)]
    by_size = defaultdict(list)
    for u in spawns:
        n = len(u[0])
        if n == 537:
            check(u[0][77] == 0xba, "copy immediate")
            n = i32(u[0], 78)
        by_size[n].append(u)
    check(len(by_size[648]) == 2, "sampler multiplicity")
    for n in (232, 648, 663):
        key = 120 if n == 663 else n
        for u in by_size[n]:
            check(u[0] == sizes[key][0] and q.all_fields(u) == q.all_fields(sizes[key]), "probe agreement")
    inputs = {0x15C94A0: by_size[511][0], 0x15C96A0: sizes[152], 0x15C98C0: sizes[192],
              0x15C9D40: by_size[872][0], 0x15CA0B0: by_size[648][0], 0x15CA2D0: by_size[663][0],
              0x15CA570: by_size[232][0], 0x15CAC30: sizes[120], 0x15CAED0: by_size[648][1]}
    return units, by_size[446][0], inputs


def resolve(redacted, starts, units, sibling, inputs):
    elf = ELFFile(BytesIO(redacted))
    text = elf.get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    got, locations = p.bindings(elf)
    by_size = defaultdict(list)
    for a, end in starts.items():
        if a in ROWS:
            check(not any(redacted[a-bias:end-bias]), "redaction")
        else:
            by_size[end-a].append(a)

    def code(a):
        check(a not in ROWS, "held-out FDE read")
        return redacted[a-bias:starts[a]-bias]

    def field(a, pos, opcode=b"\xe8"):
        buf = code(a)
        check(buf[pos-len(opcode):pos] == opcode, "witness instruction")
        return a + pos + 4 + i32(buf, pos)

    def matches(unit):
        return [a for a in by_size[len(unit[0])] if
                p.compare(unit[0], code(a), q.all_fields(unit))["relocation_qualified"]]

    # Map common roles from a disjoint sibling. Anonymous constants are in use order.
    def roles(unit):
        anon = 0
        for f, s in unit[1]:
            if s.startswith("anon."):
                anon += 1
                yield f, s, f"constant{anon}"
            else:
                role = next((tag for tag in ("NEXT_ID", "CONTEXT", "TryCurrentError", "panic_fmt",
                             "eager7destroy", "register", "panic_already_mutably_borrowed",
                             "panic_in_cleanup", "_Unwind_Resume", "memcpy") if tag in s), None)
                yield f, s, role
        check(anon == 4, "anonymous constants")

    shared = {"memcpy": 0x64DF508}  # dynamic import verified by p.bindings
    a = 0x15C8D30
    check(p.compare(sibling[0], code(a), q.all_fields(sibling))["relocation_qualified"], "plain worker spawn sibling")
    p.targets(a, code(a), sibling[1], starts, got)
    for f, _, role in roles(sibling):
        if role:
            n = f["offset"]
            base = 0 if f["kind"] == 22 else a+n+4
            value = base + i32(code(a), n)
            check(shared.setdefault(role, value) == value, "shared role conflict")
    check([shared[f"constant{i}"] for i in range(1, 5)] ==
          [0x43B857, 0x6400078, 0x6400060, 0x6400A18], "format and Location order")

    # Dispatch domains include every complete .text FDE of the corresponding extent.
    lea = b"\x48\x8d\x05"

    def identify(a, pos, call):
        table = field(a, pos+3, lea)
        if table not in got or table+24 not in got:
            return None
        poll, output = got[table], got[table+24]
        if starts.get(poll) != poll+5 or starts.get(output) != output+5:
            return None
        harness = field(poll, 1, b"\xe9")
        callback = field(output, 1, b"\xe9")
        if code(harness)[call:call+1] != b"\xe8":
            return None
        core = field(harness, call+1)
        check(core in starts and callback in starts, "scheduler callbacks")
        return dict(allocator=a, table=table, poll=poll, harness=harness, core=core, callback=callback)

    multi = []
    for n, pos in [(606, 125), (665, 145), (774, 196)]:
        for a in by_size[n]:
            if code(a)[pos:pos+3] != lea:
                continue
            row = identify(a, pos, 184)
            if row:
                if n == 606:
                    check(field(a, 90, b"\x48\x8b\x1d") == shared["memcpy"] and
                          code(a)[94] == 0xba and code(a)[99:101] == b"\xff\xd3", "multi copy")
                    row["size"] = i32(code(a), 95)
                multi.append(row)
    current = []
    for a in by_size[279]:
        if code(a)[55] != 0xe8:
            continue
        ctor = field(a, 56)
        pos = {339: 115, 377: 115, 432: 142}.get(starts.get(ctor, ctor) - ctor)
        if pos is None or code(ctor)[pos:pos+3] != lea:
            continue
        row = identify(ctor, pos, 172)
        if row:
            if starts[ctor]-ctor == 339:
                check(field(ctor, 83, b"\x4c\x8b\x25") == shared["memcpy"] and
                      code(ctor)[87] == 0xba and code(ctor)[92:95] == b"\x41\xff\xd4", "current copy")
                row["size"] = i32(code(ctor), 88)
            current.append(dict(spawn=a, **row))

    def allocators(a, unit):
        n = len(unit[0])
        if n == 537:
            check(unit[0][77] == 0xba, "compiler copy")
            return [r for r in multi if r.get("size") == i32(unit[0], 78)]
        # Established poll identities from the independent worker path and supervision.
        if n in (511, 872):
            out = [r for r in multi if starts[r["allocator"]]-r["allocator"] == 665]
            expected = 0x15EC6E0 if n == 511 else 0x14FC040
            return [r for r in out if starts[r["core"]]-r["core"] == (272 if n == 511 else 390)
                    and field(r["core"], 148 if n == 511 else 149) == expected]
        check(n == 663, "inline form")
        out = [r for r in multi if starts[r["allocator"]]-r["allocator"] == 774]
        check(len(out) == 2 and field(0x15D6730, 0x15D6BD5-0x15D6730+1) == 0x15CA2D0,
              "two inline tasks and traced caller")
        return [r for r in out if (field(r["core"], 152) == 0x15ECCB0) == (a == 0x15CA2D0)]

    def cleanup(size, core, caller):
        # Inline stage destructor -> shifted closure destructor. Both see the same enum.
        stage = field(core, 191 if size == 192 else 195)
        source = field(stage, 126)
        buf = code(source)
        if size == 120:
            check(buf[7:9] == b"\x80\x7f" and buf[10] == 2, "cmp byte")
            offset = buf[9]
            pos, op = 7, b"\x80\xbf"
        else:
            pos, op = (4 if size == 152 else 8), b"\x0f\xb6\x87"
            check(buf[pos:pos+3] == op, "movzx byte")
            offset = i32(buf, pos+3)
            if size == 192:
                pos += 4
        check(offset < size <= offset+8, "future discriminant")
        # +16 for the id and handle in the spawn closure. Resolve with disjoint calls too.
        prefix = op + (offset+16).to_bytes(4, "little")
        candidates = [a for a, end in starts.items() if a not in ROWS and end-a >= pos+len(prefix)
                      and redacted.startswith(prefix, a-bias+pos)]
        sites = {120: ([112, 194, 202, 227], [116, 198, 206, 231]),
                 152: ([106, 137], [112, 141]),
                 192: ([81, 125, 151, 239, 287, 313, 395, 421], [88, 132, 161, 255, 303, 332, 419, 445])}
        old, new = sites[size]
        ops = [buf[i:i+2] for i in old]
        check(all(op in (b"\xff\x15", b"\xff\x25") for op in ops), "indirect call or tail jump")
        refs = [field(source, i+2, op) for i, op in zip(old, ops, strict=True)]
        hits = [a for a in candidates if len(code(a)) >= max(new)+6 and
                all(code(a)[i:i+2] == op and field(a, i+2, op) == ref
                    for i, op, ref in zip(new, ops, refs, strict=True))]
        dest, = hits
        if size == 192:
            # mov byte ptr [rsp+0x102],0 then lea rdi,[rsp+0x48] before the spawn call.
            c = code(caller)
            check(c[435:438] == b"\xc6\x84\x24" and c[442] == 0 and c[450:454] == b"\x48\x8d\x7c\x24"
                  and i32(c, 438)-c[454] == offset, "caller initialization")
            outer = dict(store=435, base=450)
        else:
            # Caller cleanup and stage cleanup are identical outside these disjoint references.
            pos, offsets = ((233, [29, 51, 70, 85, 100, 108, 125, 133, 139]) if size == 152 else
                            (322, [25, 114, 196, 204, 215, 223, 229]))
            other = field(caller, pos)
            left, right = bytearray(code(other)), bytearray(buf)
            for i in offsets:
                for data in (left, right):
                    check(data[i-1] in (0xe8, 0xe9) or data[i-2:i] in (b"\xff\x15", b"\xff\x25"),
                          "caller cleanup operand")
                    data[i:i+4] = bytes(4)
            check(left == right, "caller and stage agree")
            outer = dict(caller_cleanup=other, operands=offsets)
        return dict(caller_check=outer, stage=stage, source=source, discriminant=offset, candidates=candidates, got=refs, drop=dest)

    answers = {}
    for a, unit in inputs.items():
        caller, position = CALLERS[a]
        check(field(caller, position+1) == a, "incoming call")
        options = allocators(a, unit)
        aliases = a in (0x15CA0B0, 0x15CAED0)
        check(len(options) == (2 if aliases else 1), "multi domain")
        one = options[0]
        paired = [r for r in current if (r["core"], r["callback"], r.get("size")) ==
                  (one["core"], one["callback"], one.get("size"))]
        check(len(paired) == len(options) and all(r["core"] == one["core"] and
              r["callback"] == one["callback"] for r in options), "scheduler pairing")
        facts = {}
        if a in (0x15C96A0, 0x15C98C0, 0x15CAC30):
            facts = cleanup(one.get("size", 120), one["core"], caller)
        deps, uncertain, evidence = {}, {}, []
        for f, s, role in roles(unit):
            if role:
                values = [shared[role]]
                witness = "shared." + role
            elif "bind_new_task" in s:
                values = [r["allocator"] for r in options]
                witness = "multi.allocator"
            elif "current_thread6Handle5spawn" in s:
                values = [r["spawn"] for r in paired]
                witness = "current.spawn"
            elif "spawn_inner" in s:
                values = [facts["drop"]] if facts else matches(units[s])
                witness = "cleanup.drop" if facts else "complete FDE compiler match"
            else:
                check(a == 0x15C9D40, "unexpected helper")
                if "Instrumented" in s or "drop_slow" in s:
                    # The two identical 94-byte cleanups have the same instrument and Arc refs.
                    helper, = [k for _, k in unit[1] if "with_current" in k]
                    refs = matches(units[helper])
                    check(len(refs) == 2, "worker alias domain")
                    witness = "paired 94-byte helpers +22" if "Instrumented" in s else "paired 94-byte helpers +47"
                    values = sorted({field(h, 22) if "Instrumented" in s else
                                     field(h, 47, b"\xff\x25") for h in refs})
                else:
                    check("with_current" in s, "worker cleanup")
                    values = matches(units[s])
                    witness = "complete FDE compiler match"
            evidence.append(dict(offset=f["offset"], symbol=s, witness=witness, options=values))
            if len(values) > 1:
                uncertain[s] = values
            else:
                value, = values
                check(deps.setdefault(s, value) == value, "symbol conflict")
        answers[a] = dict(values=deps, unresolved=uncertain, multi=options, current=paired, cleanup=facts,
                          incoming_call=CALLERS[a], evidence=evidence)
    return dict(shared=shared, locations=locations, answers=answers,
                sibling=[dict(offset=f["offset"], role=k) for f, _, k in roles(sibling) if k])


def predict(redacted, starts, units, sibling, inputs):
    report = resolve(redacted, starts, units, sibling, inputs)
    plans = {}
    for a, unit in inputs.items():
        facts = report["answers"][a]
        deps = facts["values"]
        unknown = facts["unresolved"]
        fixed = (unit[0], [(f, s) for f, s in unit[1] if s not in unknown])
        residual = [f for f, s in unit[1] if s in unknown]
        check(set(deps).isdisjoint(unknown) and len(residual) == len(unknown), "independent fields")
        if residual:
            check(len(residual) == 2 and all(f["kind"] == 4 for f in residual) and
                  all(len(opts) == len(set(opts)) == 2 for opts in unknown.values()), "residual domains")
        placed = q.place(fixed, a, deps)
        changed = []
        for i in range(len(fixed[1])):
            altered = q.place(fixed, a, deps, i)
            positions = [j for j, (x, y) in enumerate(zip(altered, placed)) if x != y]
            check(positions, "shifted target")
            changed.append(positions)
        plans[a] = dict(placed=placed, remaining=residual, shifts=changed)
    return report, plans


def rebuild(units, sibling, inputs):
    image = (p.ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(digest(image) == p.TARGET, "node #115 digest")
    text = ELFFile(BytesIO(image)).get_section_by_name(".text")
    bias = text["sh_addr"] - text["sh_offset"]
    _, frames, _ = p.fde_extents(image)
    starts = {f["start"]: f["end"] for f in frames if f["section"] == ".text"}
    redacted = bytearray(image)
    for a, (n, _) in ROWS.items():
        check(starts[a] == a+n, "FDE extent")
        redacted[a-bias:a-bias+n] = bytes(n)
    report, plans = predict(bytes(redacted), starts, units, sibling, inputs)
    del redacted

    source, linked, records = bytearray(), bytearray(), []
    for a, (n, offset) in ROWS.items():
        native = image[a-bias:a-bias+n]
        unit, plan = inputs[a], plans[a]
        data, placed = unit[0], plan["placed"]
        fields, residual = q.all_fields(unit), plan["remaining"]
        # Only now check the prior compiled pools and the complete target functions.
        name = {511: "monitor", 872: "worker"}.get(n, "cse")
        prior = HERE.parent / ("RE-002-node115-tokio-spawn-" + name) / "bodies.bin"
        check(data == prior.read_bytes()[offset:offset+n], "compiler predecessor")
        raw = p.compare(data, native, fields)
        after = p.compare(placed, native, residual)
        check(raw["relocation_qualified"] and after["relocation_qualified"] and
              after["raw_equal"] == (not residual), "placed comparison")
        p.verify_mutations(data, native, fields)
        p.verify_mutations(placed, native, residual)
        for f in residual:
            pos = f["offset"]
            check(placed[pos:pos+4] == data[pos:pos+4] == bytes(4), "ambiguous symbol written")
        records.append(dict(start=a, end=a+n, source_offset=len(source), prior_pool=name, prior_offset=offset,
                            raw=raw, placed=after, compiler_body_sha256=digest(data),
                            target_body_sha256=digest(native), source_body_sha256=digest(placed),
                            compiler_fields=fields, relocations=residual,
                            shifted_target_differences=plan["shifts"], resolution=report["answers"][a]))
        source.extend(data)
        linked.extend(placed)
        print(hex(a), "raw", raw["raw_equal_bytes"], "placed", after["raw_equal_bytes"], "of", n,
              "fields", len(fields), "unresolved", len(residual))
    del report["answers"]
    check(len(source) == len(linked) == 5394 and sum(r["raw"]["raw_equal_bytes"] for r in records) == 4510
          and sum(len(r["compiler_fields"]) for r in records) == 219 and
          sum(len(r["relocations"]) for r in records) == 6 and
          sum(r["end"]-r["start"] for r in records if r["placed"]["raw_equal"]) == 3448, "totals")
    print("219 original fields, 213 placed, 6 retained. All nine TLS rewrites placed.")
    print("Rejected 4491 raw literal flips, 219 omitted fields, 27 TLS instruction flips,")
    print("213 shifted targets, 5370 placed literal flips and 6 omitted residual fields.")
    return bytes(source), bytes(linked), dict(target_sha256=p.TARGET, records=records, **report)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("build", type=Path)
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    raw, linked, result = rebuild(*compile_probes(args.build.resolve()))
    for filename, data in (("bodies.bin", raw), ("placed.bin", linked),
                           ("records.json", json.dumps(result, sort_keys=True, indent=2).encode() + b"\n")):
        path = HERE / filename
        if args.write:
            path.write_bytes(data)
        check(path.read_bytes() == data, filename + " drift")
        print(digest(data), filename)


if __name__ == "__main__":
    main()
