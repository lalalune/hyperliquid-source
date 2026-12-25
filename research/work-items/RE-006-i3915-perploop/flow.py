"""RE-006 #3915. Observe side constructor and settlement stores on the same
three fills. Perturb only the two pre-settlement fee words in offline memory.
The captured ELF is never executed or changed."""
import argparse
from pathlib import Path
import json
import tempfile
from compare import (
    ENGINES, HERE, PAIRED, SAME, TARGET, Rebuild, digest, emit,
    extra_cases, previous, project, require, run_kind, witness, x,
)

SIDE = (0x50bdcd0, 0x50be0f0)
RISK = 0x4486790
WATCH = ("constructor", "risk", "settle")
FEE_OFFSETS = (0xb0, 0x1d0)
MARKS = (0x1122334455667788, 0x66778899aabbccdd)


def examine(image, wide, candidate, poison=False):
    case = next(c for c in extra_cases() if c[0] == "asset10001")
    machine = run_kind(candidate, wide)(image)
    memory = machine.memory
    write = memory.write
    put = memory.put_bytes
    step = machine.step
    calls = {
        SIDE[wide]: ("constructor", x.RDI, 0x120),
        RISK: ("risk", x.RSI, 0x278),
        SAME["apply_fill"]: ("settle", x.RDX, 0x278),
    }
    current = None
    timelines = []
    seen = []
    pc = None

    def intercept(address, n):
        if current:
            key, base, end, ret, changes, before = current
            if address < end and address+n > base:
                changes.append((hex(pc), address-base, n))

    def write_value(address, n, value):
        intercept(address, n)
        write(address, n, value)

    def write_block(address, data):
        intercept(address, len(data))
        put(address, data)

    def snapshot(key, base):
        if key == "constructor":
            return [hex(machine.q(base+0xb0))]
        return [hex(machine.q(base+t)) for t in (*FEE_OFFSETS, 0x248)]

    def watch(row):
        nonlocal current, pc
        pc = row.va
        if current and pc == current[3]:
            key, base, end, ret, changes, before = current
            after = snapshot(key, base)
            changed = set()
            for site, offset, n in changes:
                changed.update(range(offset, offset+n))
            if key == "constructor":
                require(not changed.intersection(range(0xb0,0xb8)) and before == after, "fee slot untouched")
                require(set(range(0xf0,0x10c)) <= changed, "owner and ID written")
            else:
                require(before[2] == after[2] == hex(10001), "asset before and after")
                require(not changed.intersection(range(0x248,0x250)), "asset word untouched")
                fees = {j for k in FEE_OFFSETS for j in range(k,k+8)}
                if key == "settle":
                    require(fees <= changed, "both fees assigned")
                    if poison:
                        require(before[:2] == list(map(hex, MARKS)), "canaries supplied")
                else:
                    require(not fees.intersection(changed), "risk leaves fees untouched")
            timelines.append(dict(phase=key, before=before, after=after, writes=changes))
            current = None
        if pc in calls:
            key, reg, size = calls[pc]
            require(current is None, "disjoint observations")
            base = machine.regs[reg]
            if key == "settle" and poison:
                for k, v in zip(FEE_OFFSETS, MARKS):
                    write(base+k,8,v)
            current = (key,base,base+size,machine.q(machine.regs[x.RSP]),[],snapshot(key,base))
            seen.append(key)
        return step(row)

    memory.write = write_value
    memory.put_bytes = write_block
    machine.step = watch
    world, lines, _ = previous.run(image,case,kind=lambda *args:machine)
    projection = project(world,lines)
    witness(case,projection)
    require(current is None and seen == ["constructor","constructor","risk","settle"]*3,
            "exactly three ordinary two-sided trades")
    return projection,timelines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save",action="store_true")
    args = parser.parse_args()
    image = x.load_image()
    require(digest(image.blob) == TARGET,"node #115")
    cies, fdes = x.eh_frame_records(image.blob,image.sections)
    cie = cies[next(f["cie"] for f in fdes if f["start"] == ENGINES[0])]
    personality = image.relative()[cie["personality_slot"]]
    result = {"target":TARGET,"layouts":[]}
    for wide in (0,1):
        scoped = [PAIRED["step"][wide],SIDE[wide],RISK,SAME["apply_fill"],SAME["resize"]]
        bodies = {hex(va):digest(previous.fde_body(image,va)) for va in scoped}
        with tempfile.TemporaryDirectory() as tmp:
            rebuilt = Rebuild(image,Path(tmp),wide,personality)
            baseline = None
            rows = {}
            for label,source in (("node",None),("rust",rebuilt)):
                for poison in (False,True):
                    proj,timeline = examine(image,wide,source,poison)
                    if baseline is None:
                        baseline = proj
                    require(proj == baseline,"projected results independent of pre-settlement fees")
                    rows[label+("_poison" if poison else "")] = timeline
            result["layouts"].append(dict(wide=wide,helpers=bodies,candidate=rebuilt.meta["body"],
                                          fills=[v for k,v in baseline["outputs"] if k=="apply_fill"],
                                          observations=rows))
            print(f"layout {wide} both bodies, unmodified and poisoned, 3 fills each")
    emit(HERE/"flow.json",(json.dumps(result,sort_keys=True,indent=1)+"\n").encode(),args.save)


if __name__ == "__main__":
    main()
