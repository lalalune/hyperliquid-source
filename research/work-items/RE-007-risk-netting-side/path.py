"""Run only the independent Rust model, using the two published rule lists."""
from collections import Counter
from itertools import product
from pathlib import Path
import subprocess
import sys
import tempfile

from reader import RUST, elf, joined, need, source
import risk_position_family115 as family
import risk_position_update115 as update

LO, HI = -(1<<63), (1<<63)-1


def inputs():
    for store, side, mode, d, value, mark in product(
        range(4), [0, 1, 256], range(3), [1, 3, 20, 21, 49],
        [-101, -100, -99, 0, 100], [0, 49, 99, 100, 101, 151, 201]
    ):
        for size, acc in ([(0, 0)] if store < 2 else [(-2, 99), (2, -301), (2, -300), (2, -299)]):
            yield store, side, mode, d, acc, size, 0 if store == 0 else 3, value, 0, 2, 100, mark
    # The cap is observable in the alert count even if the verdict survives.
    yield 1, 0, 1, 49, 0, 0, LO + 5, -99, 0, 2, 100, 100
    for store, side, mode in product([2, 3], [0, 1, 256], [0, 1]):
        for size, acc, balance, value, margin, qty, px, mark in [
            (0,0,0,LO,1,0,0,1), (1,HI,0,0,0,0,0,1), (2,0,0,0,0,0,0,HI),
            (0,0,LO,1,0,1,1,1), (0,0,LO,0,0,1,1,1), (0,0,0,0,0,HI,2,1),
            (0,0,0,0,-1,0,0,0), (0,0,0,0,0,-1,0,0), (1,0,0,0,0,0,0,-1),
            (0,0,0,HI,0,1,0,1), (0,0,0,HI,0,1,1,0),
        ]:
            yield store,side,mode,3,acc,size,balance,value,margin,qty,px,mark


def expected(args, sites, mutant="", trace=None):
    store,side,mode,d,acc,size,base,value,margin,qty,px,mark = args
    keys = [bytes([k])*20 for k in (1,2)]
    key = keys[int(side != 0)]
    accounts = [] if not store else [(key, family.Container("small", [], acc=base))]
    case = family.TestCase("side", side, keys, accounts, False, (value, margin),
                           10000, qty, px, mark, (2, 0, 0, 0))
    # Ask the caller rules for the transition arguments. A tag 2 result
    # makes the first pass stop immediately after this call.
    mutation = frozenset([mutant]) if mutant else frozenset()
    result = family.spec_test(case, sites, mutation)
    calls = [e for e in result[-1] if e[0] == "next"]
    events = ()
    if calls:
        (_, _, _, delta, _, floor, _), = calls
        lev = d if store >= 2 or mutant == "uncapped" else min(d,20)
        if mutant == "reset" and store >= 2:
            acc = size = 0
        c = update.mk("side", mode=int(mode != 0), divisor=lev, acc=acc if mode else 0,
                      size=size, px=px, delta=family.signed(delta), base=base,
                      floor=family.signed(floor), cap=mark)
        status, cash, row, events, _ = update.spec_run(c)
        if status == "ok":
            case.step = row[0], row[2], row[3], cash
            result = family.spec_test(case, sites, mutation)
        else:
            need(status == "err", status)
    if trace is not None:
        for event in result[-1]:
            if event[0] == "sat":
                trace.append(event[2])
            elif event[0] == "next":
                trace.extend(events)
    return (result[1] if result[0]=="ret" else 3,
            len(events) + sum(e[0]=="sat" for e in result[-1]))


def main(source=source):
    target = elf.Target()
    need(family.SHA256 == update.SHA256 == elf.TARGET_SHA256, "digest")
    sites = family.Sites(family.Image(target.blob))
    need(sites.test_size == 0x648be00 and sites.test_sat_diff == 0x64935f8
         and sites.test_sat_mul == 0x648ba50, "caller locations")
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    deps = joined.dependencies()
    cases = list(inputs())
    data = "".join(" ".join(map(str, row))+"\n" for row in cases)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        src = source(root/"test")
        text = src.read_text()
        text = text[:text.index('unsafe extern "Rust" {\n\n    fn cross')] + text[text.index("static EMPTY:"):]
        text = text.replace("unsafe { report(0) }","alert(0)").replace("unsafe { out(k, loc) }","super::alert(k)")
        src.write_text(text+Path(__file__).with_suffix(".rs").read_text())
        binary = root/"model"
        print(*RUST[:2], *RUST[3:-2], "<tmp>/side.rs <locked dependencies> -o <tmp>/model")
        subprocess.run(RUST[:2]+RUST[3:-2]+[src]+deps+["-o",binary],check=True)
        out = subprocess.run([binary], input=data, text=True, capture_output=True, check=True).stdout
    totals = Counter()
    results = []
    for args, line in zip(cases, out.splitlines(), strict=True):
        got = tuple(map(int,line.split()))
        want = expected(args, sites)
        need(got == want, (args,got,want))
        totals[got] += 1
        results.append(want)
    print("cases",len(cases),"outcome/alerts",sorted(totals.items()))
    need(len(cases) == 15883 and len(totals) == 8, "fixture coverage")
    print("streams",elf.sha(data.encode()),elf.sha(out.encode()))
    for mutant in ["reset", "flip_on_word", "floor_zero", "tag_xor_dropped", "uncapped"]:
        differences = [(a, want, bad) for a, want in zip(cases, results, strict=True)
                       if (bad := expected(a, sites, mutant)) != want]
        need(differences, mutant)
        print(mutant, len(differences), "first", differences[0])


if __name__ == "__main__":
    main()
