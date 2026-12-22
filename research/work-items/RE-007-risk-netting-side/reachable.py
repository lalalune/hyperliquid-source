"""RE-007 #3916. Witness the feasible close paths of node #115 without executing it."""
from functools import lru_cache
from operator import add, mul, sub
from pathlib import Path
import subprocess
import tempfile

import credit
from events import BAL, NTL
from payment import MOVE, P, bodies, decode, elf, need, paths
from share import LO, HI

MASK = 2**64 - 1
ARITH = {"add": add, "sub": sub, "imul": mul}


def signed(x):
    return ((x - LO) & MASK) + LO


def evaluate(inputs, exact_share=False):
    size, delta, price, acc, cash = inputs
    need(LO <= size <= HI and LO <= delta <= HI and size*delta < 0, "opposite")
    need(LO <= acc <= HI and LO <= cash <= HI and 0 <= price <= MASK, "bounds")
    part = min(abs(size), abs(delta))
    values = {"size": size, "price": signed(price), "cash": cash, "part": part,
              "old_abs": abs(size), "delta_abs": abs(delta),
              "closed": part if delta > 0 else -part}

    def wide(term):
        op, left, right = term
        return ARITH[op](ev(left), ev(right))

    @lru_cache(None)
    def ev(term):
        if isinstance(term, str):
            return values[term]
        if isinstance(term, int):
            return signed(term)
        op, *args = term
        if op == "field":
            need(args == [8], "accumulator")
            return acc
        if op in ARITH:
            return signed(wide(term))
        if op == "overflow":
            return wide(args[0]) != ev(args[0])
        v = ev(args[0])
        if op == "negative":
            return v < 0
        if op == "positive":
            return v > 0
        if op == "zero":
            return v == 0
        if op == "not":
            return not v
        if op == "if":
            return ev(args[1] if v else args[2])
        w = ev(args[1])
        if op == "unsigned_lt":
            return (v & MASK) < (w & MASK)
        if op == "allocation":
            a = ev(args[2])
            if exact_share:
                return (1 if a >= 0 else -1)*(abs(a)*v//w)
            return min(HI, max(LO, int((float(v)/float(w))*float(a))))
        if op == "sar":
            return v >> w
        need(op == "xor", op)
        return signed(v ^ w)
    return ev


def select(routes, inputs, exact_share=False):
    ev = evaluate(inputs, exact_share)
    (index, effects, pcs), = [(j, out, pcs) for j, (guards, out, pcs) in enumerate(routes)
                             if all(ev(term) == bit for term, bit in guards)]
    trace = []
    for effect in effects:
        kind = effect[0]
        if kind == "report":
            trace.append({BAL: "B", NTL: "N"}[effect[1]])
        elif kind == "row":
            need(effect[1:3] == (8, 8), "store")
            trace.append("store "+str(ev(effect[3])))
        elif kind == "remaining":
            trace.append(f"join {ev(effect[1])} {ev(effect[2])}")
        else:
            need(effect == ("out", 0, 4, 2), "reject")
            trace.append("reject")
    return index, " ".join(trace), pcs


def feasible(guards, route):
    if 0xf9 not in route and 0x390 not in route:
        return True
    bits = [int(choice) for _, choice in guards]
    # Three entries per arm. The old product fails, the product fits
    # but the mark addition fails, or both fit. See README for exclusions.
    product_overflow = bits[2]
    sum_overflow = not product_overflow and bits[3]
    tail = bits[4 if product_overflow else 5:]
    if 0xf9 in route:
        debit, credit_over, cost, separate = tail
        return not debit and not (credit_over and not cost and (sum_overflow or separate))
    debit, tentative, crosses, *rest = tail
    if tentative or (crosses and not rest[0]):
        return False
    if product_overflow:
        return not crosses
    if sum_overflow:
        return not crosses or debit
    return not debit


def cases():
    # size, delta, price, accumulator, initial cash
    h = 1 << 62
    yield from [
        (1, -1, 0, 0, 0), (1, -1, 1, 0, HI), (1, -1, 0, 1, HI), (1, -1, 1, 1, HI),
        (1, -1, 0, -1, 0), (1, -2, 0, -1, 0), (1, -2, 0, -1, LO),
        (2, -1, HI, 0, 0), (2, -1, HI, 0, 1), (2, -1, HI, -2, LO),
        (2, -1, h, 2, HI), (-2, 1, HI, 0, 0), (-2, 1, HI, -2, 0),
        (2, -1, 1, HI, 0), (2, -1, h-1, HI, 1), (2, -1, 1, HI, HI),
        (-2, 1, h-1, -h, 0), (-1, 1, 1, LO, 0), (-1, 2, 1, LO, 0), (-1, 2, 1, LO, -1),
        (2, -2, HI, 0, 0), (-1, 1, HI+1, 0, 0),
    ]
    for cash in (-1, 0, HI):
        yield (1, -1, h, h-1, cash)
        yield (2, -1, HI, 2, cash)
        yield (1, -1, 1, HI, cash)
    # Extra boundaries include a representable negative product of -2**63.
    yield from [(2, -2, h, 0, 0), (LO, HI, 1, HI, LO), (HI, LO, 1, LO, HI),
                (1, -1, MASK, 0, 0), (-1, 1, 2**53+1, 2**53+1, LO)]


def probe(rows):
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)/"trace"
        credit.source(root)
        math = root/"math.rs"
        text = math.read_text()
        prefix, tail = text.split("delta = residual(delta, close);")
        need(prefix.count("*acc = ") == 3, "three accumulator stores")
        for store in ("debit(*acc, share)", "debit(*acc, cost)", "0"):
            before = "*acc = "+store+";"
            need(prefix.count(before) == 1, "store")
            prefix = prefix.replace(before, before+' print!(" store {}", *acc);')
        math.write_text(prefix + "return Some((p, cash));" + tail)
        (root/"trace.rs").write_bytes((P/"close_trace.rs").read_bytes())
        flags = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Coverflow-checks=yes",
                 "-Awarnings", "trace.rs", "-o", "trace"]
        print(*flags)
        subprocess.run(flags, cwd=root, check=True)
        inputs = "".join(" ".join(map(str, row))+"\n" for row in rows)
        return subprocess.check_output(["./trace"], cwd=root, input=inputs, text=True).splitlines()


def main():
    obj, raw = bodies()
    print("RE-007 #3916 #115", elf.TARGET_SHA256, hex(MOVE), hex(MOVE+len(raw)))
    print("flat", len(obj), elf.sha(obj), "target", len(raw), elf.sha(raw))
    native = decode(raw)
    left, right = [list(paths(decode(body), side, arm="close")[0])
                   for side, body in enumerate((obj, raw))]
    need(len(left) == len(right) == 98 and
         all(a[:2] == b[:2] for a, b in zip(left, right)), "close expressions")
    allowed = {j for j, (guards, _, route) in enumerate(right) if feasible(guards, route)}
    rows = list(cases())
    reached, rounding = set(), []
    for row, result in zip(rows, probe(rows), strict=True):
        j, trace, route = select(right, row)
        need((j, trace) == select(left, row)[:2] and trace == result.strip(), (row, trace, result))
        reached.add(j)
        if trace != select(right, row, exact_share=True)[1]:
            rounding.append(row)
        calls = [hex(MOVE+pc) for pc in route if native[pc].mnemonic == "call"]
        print(j, *row, "=>", trace, calls)
    need(allowed == reached and len(reached) == 31, (sorted(allowed-reached), sorted(reached-allowed)))
    print("witnessed", len(reached), "of", len(right), sorted(reached))
    need(len(rows) == 36 and len(rounding) == 7, "rounding controls")
    print("rational control differs", len(rounding))
    need((1, -1, 1 << 62, (1 << 62)-1, -1) in rounding, "rounded share")

    # Invert only the conditional opcode. Re-derive the effects of the
    # resulting static paths without changing the reference expressions.
    for pc, expected in [(0xb01, 8), (0xb65, 14), (0x3af, 7), (0x38a, 10)]:
        bad = bytearray(raw)
        bad[pc+(bad[pc] == 15)] ^= 1
        changed = list(paths(decode(bad), 1, arm="close")[0])
        different = [n for n, row in enumerate(rows)
                     if select(changed, row)[1] != select(right, row)[1]]
        need(len(different) == expected, "undetected condition change")
        print("inverted", hex(MOVE+pc), native[pc].bytes.hex(), "changed rows", different)


if __name__ == "__main__":
    main()
