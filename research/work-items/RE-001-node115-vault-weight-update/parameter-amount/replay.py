"""Exercise the actual nested mode-1 call from the indexed amount path."""
from collections import Counter
from contextlib import redirect_stdout
import io
from pathlib import Path
import runpy
import vault_amount_helper115 as v
import vault_base_conversion115 as b

here = Path(__file__).resolve().parent
with redirect_stdout(io.StringIO()) as buf:
    old = runpy.run_path(str(here.parent/"indexed-amount/replay.py"))
print(*buf.getvalue().splitlines()[-5:], sep="\n")
a = old["probes"]
base, image = a["base"], a["image"]
for slot, target in [(b.SLOT_LOOP,b.LOOP),(b.SLOT_CALLEE,b.CALLEE)]:
    if not (base["rel"][slot][:2] == (8,target)):
        raise AssertionError()
    print(hex(slot),base["rel"][slot])
for start in [v.FEE,b.LOOP,b.CALLEE]:
    base["window"](*image.exact_fde(start),*image.exact_fde(start))


class Nonempty(old["Whole"]):
    def on_overflow(self, machine):
        super().on_overflow(machine)
        if machine.regs[v.RSI] == v.LOC_TOTAL:
            # The row and final signed check share one source location.
            site = 0x44a9771 if v.MAP2 in machine.seen else 0x448b959
            if not (site in machine.seen):
                raise AssertionError()
            self.log[-1] = ("overflow", site)

    def fresh(self, case):
        super().fresh(case)
        mem = self.machine.memory
        mem.statics[b.SLOT_CALLEE] = b.CALLEE
        mem.statics[b.SLOT_UNWRAP] = b.SLOT_UNWRAP
        data, ring = v.HEAP_BASE+0xb000, v.HEAP_BASE+0xc000
        for i, value in enumerate([41,5,self.value]):
            mem.put_bytes(data+96*i,bytes([0x32])*96)
            mem.write(data+96*i+32,8,value)
        mem.write(v.SELF+0x150,8,data)
        mem.write(v.SELF+0x158,8,3)
        for i, word in enumerate([3,ring,2,2]):
            mem.write(self.cell_at+8*i,8,word)
        for at, key, row in [(ring+144,1,b.row_value(1,3,7,2)),(ring,self.k,self.row)]:
            mem.write(at,8,key)
            b.Harness.put_row(self,at+8,row)
        return bytes(mem.heap[:v.USED])


h = Nonempty(image)
m = h.machine
# The outer evaluator writes the truncated product but omits IMUL flags.
# Reuse the conversion evaluator for exactly the instruction feeding JO.
outer_step = m.step


def step(row):
    if row.va == 0x448b81c:
        if not (row.op == "imul2" and row.next == 0x448b821):
            raise AssertionError()
        return b.Machine.step(m,row)
    return outer_step(row)


m.step = step
m.real |= {b.LOOP,b.CALLEE}
m.slots[b.SLOT_UNWRAP] = lambda machine: b.Harness.on_unwrap(h,machine)
inputs, expected, counts = [], [], Counter()
hi, top = b.INT_MAX,b.U64
for i in range(512):
    start, held, x, y = [(hi,100,hi,10**14),(hi-50,top,101,10**14+1),
                          (hi+1,123,top,top),(19,99,1,10**14)][i%4]
    h.params = 2,2,0,x,y
    h.k = 10003 if i%11==0 else 10002
    h.value = [1,hi,hi+1,123,2**34,0,9,hi//2][i//4%8]
    h.row = b.row_value([0,1,2,257][i//8%4],0 if i%7==0 else 333,
                        [hi, -hi, -33, 42][i//32%4],[1,-1,-2,-hi][i//128])
    ring = v.Store("deque",[(0,held)],1,0)
    case = v.Case("nonempty",bytes([17])*20,start,0,3,ring,v.Store("deque",[],0,0),3,
                  v.Store("tree"),0,0,0,(1,0),(1,0))
    m.seen.clear()
    try:
        out, log = h.run(case)
        if out[0]=="ret":
            result = str(v.signed(out[1]))
        else:
            if not (out == ("panic","bounds") and log[-1] == ("bounds",3,3)):
                raise AssertionError()
            result = "bounds3"
    except b.Panicked as exc:
        if not (str(exc) == "unwrap"):
            raise AssertionError()
        result, log = "unwrap", h.log
    except v.Halt as exc:
        if not (str(exc) in ("division by zero at 0x448b85a","division by zero at 0x448b884")):
            raise AssertionError(exc)
        result, log = "division", h.log
    success = result not in ("unwrap","division","bounds3")
    if not ({b.LOOP,b.CALLEE,0x448b847} <= set(m.seen)):
        raise AssertionError()
    if not ((v.MAP2 in m.seen) == (v.EXTRA in m.seen) == success):
        raise AssertionError()
    init = [e for e in log if e[0] in ("init","once")]
    if not (init == [("init",v.FLAG1)] + ([("init",v.FLAG2),("once",)] if success else [])):
        raise AssertionError()
    labels = {b.LOC_SIGNED:"S",b.LOC_UNSIGNED:"U",0x448b959:"R",v.LOC_SUM:"H",0x44a9771:"T"}
    events = "-"+"".join(labels[e[1]] for e in log if e[0]=="overflow")
    fields = [start,held,x,y,h.value,*h.row[:4],h.k]
    inputs.append(" ".join(str(n & top) for n in fields)+"\n")
    expected.append(f"{result} {events} "+("111" if success else "100"))
    group = ("ok" if success else result,events)
    if not counts[group]:
        print(i,fields,expected[-1],log)
    counts[group] += 1
print(sorted(counts.items()))
if not (v.LOC_TOTAL == b.LOC_CALLEE):
    raise AssertionError()
print("shared location", hex(v.LOC_TOTAL), "rows with row diagnostic", sum("R" in x for x in expected))
for level in (0,3):
    a["build"](here/"probe.rs",inputs,expected,level)
for mutation in [("totals.total,", "totals.adjusted_start,"),("totals.total,", "cell.start,"),
                 ("totals.total, held,", "totals.total, 0,")]:
    a["build"](here/"probe.rs",inputs,expected,3,mutation)
