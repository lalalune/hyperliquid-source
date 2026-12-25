"""Narrow the residual masks without revising any failed forecast."""
from capture import require
from predict import ext, place
from view import one
import byte_progress


# Decision after scoring. These structural checks may only retain a field
# that was already predicted by the original, immutable first pass.
LIMIT = {
    0x35c31a0: "Repeated eight-byte role disagrees with the local primitive.",
    0x3d1ebc0: "Keep the paired bucket and scalar. Asset, price and option roles are ambiguous.",
    0x3d26420: "The three-map ordering shifted. Both scalar candidates also have aliases.",
    0x3d29410: "The four-entry unreferenced series ends before the reused eight-byte field.",
    0x3d38b00: "Both scheduled-cancel fields have multiple competing layouts.",
    0x3d39030: "Common scalar roles failed. The one-byte field alone lacks a distinct anchor.",
    0x430a160: "Only the unique trailing 48-byte field is separated from the three eight-byte roles.",
    0x44e7560: "Reused aliases and multiple plausible orders across the three eight-byte roles.",
    0x44f3030: "Distinct one-byte and 16-byte prefix. Both trailing scalars have competing aliases.",
    0x46f5490: "The sibling-pair rule failed. Multiple descriptors share the same scalar methods."
}


def series(v, a, order):
    widths = [v.widths(a)[k] for k in order]
    return one((p for p in v.desc if all(p+40*j not in v.refs and
               v.desc.get(p+40*j, ())[:2] == w for j, w in enumerate(widths))), "exclusive width series")


def pair(v):
    # One exterior function shares the compound descriptor and its second
    # child's descriptor. Match *both* the visit and constructor methods.
    a = 0x46f4560
    direct = []
    for i in v.md.disasm(v.code(a), a):
        if i.mnemonic in ("call", "jmp") and "rip" in i.op_str:
            direct.append(v.rela[i.address+i.size+i.disp])
    require(direct == [0x14196d0, 0x14199b0, 0x141a020, 0x141b3c0], "child method pairs")
    outer = [p for p, row in v.desc.items() if row[:2] == (16, 8) and row[3] == a]
    def constructor(entry):
        if entry == direct[2]:
            return True
        seq = list(v.md.disasm(v.code(entry), entry))
        return len(seq) == 1 and seq[0].mnemonic == "jmp" and "rip" in seq[0].op_str and \
            v.rela.get(entry+seq[0].size+seq[0].disp) == direct[2]

    child = [p for p, row in v.desc.items() if row[:2] == (8, 8) and row[3] == direct[3]
             and constructor(row[4])]
    common = [(x, y, owner) for x in outer for y in child for owner in
              {t for t, _ in v.refs.get(x, ())} & {t for t, _ in v.refs.get(y, ())}]
    x, y, owner = one(common, "unique exterior pair")
    require({x, y} <= set(ext(v, owner)), "paired loads")
    return [x, y]


def controlled(v):
    result = {}
    for a, order, keep in [(0x3d29410, [0, 1, 2, 3], [0, 1, 2, 3]),
                           (0x430a160, [0, 1, 3], [3]), (0x44f3030, [0, 1], [0, 1])]:
        p = series(v, a, order)
        result[a] = {k: p+40*order.index(k) for k in keep}
        # A visible use of any retained table disqualifies this series.
        for item in result[a].values():
            require(item not in v.refs, "series is not exclusive")
            v.refs[item] = [(0, 0)]
            try:
                series(v, a, order)
            except ValueError:
                pass
            else:
                raise ValueError("accepted nonexclusive series")
            finally:
                del v.refs[item]
    x, y = pair(v)
    result[0x3d1ebc0] = {0: x, 4: y}
    for p in (x, y):
        saved = v.refs.pop(p)
        try:
            pair(v)
        except ValueError:
            pass
        else:
            raise ValueError("accepted missing paired load")
        finally:
            v.refs[p] = saved
    require(sum(map(len, result.values())) == 9, "partial PC32 proof count")
    return result


def publish(v, anchors, row, exact, target):
    a, model = row["start"], v.models[row["start"]]
    require(exact == (a not in LIMIT), "changed miss set")
    if exact:
        confirmed = dict(enumerate(row["targets"]))
    else:
        confirmed = dict(anchors.get(a, {}))
        helper, _ = v.group(a)
        confirmed[len(row["targets"])-1] = helper
    for pos, val in confirmed.items():
        require(val == row["targets"][pos], "not the original prediction")
    use = [confirmed.get(j) for j in range(len(row["targets"]))]
    blob = place(a, model, use)
    residual = [f for i, f in enumerate(model["fields"]) if i not in confirmed]
    compiler = bytes.fromhex(model["body"])
    for f in residual:
        k = f["offset"]
        require(f["kind"] == 2 and blob[k:k+4] == compiler[k:k+4] == bytes(4), "retained field")
    measured = byte_progress.compare(blob, target, residual)
    require(measured["relocation_qualified"] and measured["raw_equal"] == exact, "residual comparison")
    # Exercise each accepted relative operand independently, even in a
    # non-exact window, using the unchanged original residual metadata.
    for index in confirmed:
        pos = model["fields"][index]["offset"]
        changed = blob[:pos]+bytes([blob[pos] ^ 1])+blob[pos+1:]
        require(not byte_progress.compare(changed, target, residual)["relocation_qualified"],
                "altered operand accepted")
    return blob, dict(residual=residual, accepted=len(confirmed), measure=measured,
                      limit=LIMIT.get(a))


def arities(v):
    """Quantify the helper-family heuristic on exterior direct calls."""
    samples, bad, used = 0, [], {}
    for dest, uses in sorted(v.calls.items()):
        for a, off in uses:
            if a >= 0x4a00000:
                continue
            ins = one((i for i in v.md.disasm(v.code(a), a) if i.address == a+off), "exterior boundary")
            require(ins.mnemonic == "call" and ins.operands[0].imm == dest, "exterior edge")
            x = 0x15b4950 if a < 0x2000000 else 0x2456840 if a < 0x3000000 else 0x43071c0
            if x not in used:
                used[x] = v.group(x)[1]["siblings"]
            samples += 1
            if hex(dest) not in used[x]:
                bad.append([hex(a), hex(a+off), hex(dest)])
    require(samples == 626 and len(bad) == 1 and bad[0][0] == "0x262f7d0", "helper family census")
    return dict(checked=samples, hit=samples-len(bad), exceptions=bad)
