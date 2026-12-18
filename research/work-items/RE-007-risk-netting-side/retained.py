"""Check the recorder's retained Site across successive typed updates."""
import ast
from collections import Counter
from pathlib import Path
import subprocess
import tempfile

import events
import price
from events import LOC, GAP, RUST, elf, need
from path import update, expected, inputs, family

HERE = Path(__file__).parent


def cases():
    high = (1<<63)-1
    yield update.mk("no site", delta=0)
    yield update.mk("plain overflow before price rejection", mode=0, size=high, delta=1, px=-1)
    yield update.mk("no report after rejection", delta=0)
    yield update.mk("isolated overflow then fee", size=high, delta=1, px=1, cap=1, divisor=1, acc=high)
    yield update.mk("bad payment after fee", size=0, delta=1, px=-1, cap=1, divisor=1, acc=high)
    yield update.mk("quotient panic after fee rejection", delta=-2, px=1, cap=1<<62, divisor=1)
    yield from update.named_cases()
    yield from update.grid_cases()
    for i in range(5):
        yield from update.vector_cases(10000, seed=0x5eed115+i)


def verify(rows, output):
    lines = {entry[2]:va for va, entry in LOC.items() if va != GAP}
    previous = 0
    totals, controls, reports = Counter(), Counter(), Counter()
    for i,(case, line) in enumerate(zip(rows, output.splitlines(), strict=True)):
        status, cash, record, trace, _ = update.spec_run(case)
        text, raw, last = line.split("|")
        got = tuple(lines[v] for v in ast.literal_eval(raw))
        m,d,acc,s,a,b,k,g,t = record
        want = status if status != "ok" else f"ok {cash} {m} {d} {acc if m else 0} {s} {a} {b} {k} {g} {t&0xffffffff}"
        retained = trace[-1] if trace else previous
        need(text == want and got == trace and (lines[int(last)] if int(last) else 0) == retained, case.name)
        if i < 6:
            print(case.name, text, "trace", [hex(v) for v in trace], "retained", hex(retained))
        controls["first wins"] += bool(trace and trace[0] != retained)
        controls["clear on entry"] += bool(not trace and retained)
        controls["discard failed reports"] += bool(status=="err" and trace and previous != retained)
        controls["merge size sites"] += events.CHANGE in trace
        previous = retained
        totals[status, bool(trace)] += 1
        reports.update(trace)
    print("typed outcomes with report flag", sorted(totals.items()))
    print("reports", [(hex(v),n) for v,n in sorted(reports.items())])
    print("distinguished", sorted(controls.items()))
    need(len(rows) == 43644 and sum(reports.values()) == 3700, "fixture coverage")
    need(min(controls.values()) > 0 and set(reports) == set(lines.values()), "negative controls")


def sides(exe, t):
    sites = family.Sites(family.Image(t.blob))
    need((sites.test_sat_diff,sites.test_sat_mul) == (GAP, events.NTL), "caller sites")
    hi,lo = (1<<63)-1, -(1<<63)
    cases = []
    for store in [2,3]:
        for side in [0,1,256]:
            sign = -1 if side & 255 else 1
            cases += [
                (store,side,0,1,0,sign*hi,0,lo,1,2,0,0),
                (store,side,0,1,0,sign*hi,0,lo,1,2,-1,0),
                (store,side,1,1,hi,1,0,lo,1,0,0,1),
                (store,side,1,1,hi,1,0,0,0,1,1,1),
                (store,side,1,1,hi,1,0,0,0,1,-1,1),
            ]
    cases.extend(inputs())
    data = "".join(" ".join(map(str, c))+"\n" for c in cases)
    output = subprocess.run([exe,"sides"], input=data, stdout=subprocess.PIPE, text=True, check=True).stdout
    print("composed", len(cases), "streams", elf.sha(data.encode()), elf.sha(output.encode()))
    retained = 0
    changes = Counter()
    for i,(case,line) in enumerate(zip(cases,output.splitlines(),strict=True)):
        trace = []
        verdict,count = expected(case, sites, trace=trace)
        result,raw,last = line.split("|")
        actual = ast.literal_eval(raw)
        want = [LOC[x][2] for x in trace]
        retained = want[-1] if want else retained
        need(len(trace) == count and (int(result),actual,int(last)) == (verdict,want,retained), case)
        if i < 5:
            print("side", case, verdict, [hex(x) for x in trace], "retained line", retained)
        changes[GAP in trace, events.NTL in trace, len(trace)] += 1
    need(changes[True,False,3] and changes[True,True,2], "multiple reports")
    print("gap, notional, count", sorted(changes.items()))


def main():
    need(family.SHA256 == update.SHA256 == elf.TARGET_SHA256, "rules digest")
    t = elf.Target()
    print("RE-007 #3916 node #115", elf.TARGET_SHA256)
    for va in (events.A, events.MOVE, events.EVENT):
        print(hex(va), elf.sha(t.read(va, t.fde_extent(va))))
    price.verify(t)
    args = events.deps()
    rows = [c for c in cases() if c.args[0] in (0, 1) and c.args[1]]
    data = "".join(" ".join(map(str, c.args))+"\n" for c in rows)
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        root = Path(tmp)
        src = events.source(root/"probe")
        text = src.read_text()
        need(text.count("overflow_event(Kind::K0);") == 4, "four sites")
        text = text[:text.index('unsafe extern "Rust" {\n\n    fn cross')] + text[text.index("static EMPTY:"):]
        fixture = (events.P/"path.rs").read_text().replace("fn main()", "fn sides()")
        fixture = fixture.replace('println!("{} {}", label, ALERTS.get());',
                                  'println!("{}|{:?}|{}", label, TRACE.take(), observed());')
        src.write_text(text.replace("overflow_event(Kind::K0);", "overflow_event(Kind::K0); record();")
                       + (HERE/"retained.rs").read_text() + fixture)
        exe = root/"probe-bin"
        command = RUST[:2] + RUST[3:-2]
        print(*command, "<tmp>/side.rs <locked dependencies> -o <tmp>/probe-bin")
        subprocess.run(command+[src]+args+["-o", exe], check=True)
        out = subprocess.run([exe], input=data, stdout=subprocess.PIPE, text=True, check=True).stdout
        sides(exe, t)
        # Same arithmetic, wrong report site for an overflowing position write.
        math = src.parent/"math.rs"
        need(math.read_text().count("crate::size_limit();") == 1, "one size operation")
        math.write_text(math.read_text().replace("crate::size_limit();", "crate::size_change();"))
        subprocess.run(command+[src]+args+["-o", exe], check=True)
        sample = "\n".join(data.splitlines()[:3])+"\n"
        bad = subprocess.run([exe], input=sample, stdout=subprocess.PIPE, text=True, check=True).stdout
        before, after = out.splitlines()[:3], bad.splitlines()
        need(before[0] == after[0] and before[1:] != after[1:] and
             all(x.split("|")[0] == y.split("|")[0] for x,y in zip(before, after, strict=True)),
             "verdict alone misses wrong site")
        need(after[1:] == ["err|[68, 68]|68", before[2].split("|")[0]+"|[]|68"], "mutant trace")
        print("wrong size site", after[1:])
    print("cases", len(rows), "streams", elf.sha(data.encode()), elf.sha(out.encode()))
    verify(rows, out)


if __name__ == "__main__":
    main()
