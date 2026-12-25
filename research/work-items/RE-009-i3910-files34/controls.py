"""Retain deliberately wrong calls, aliases, lengths and release projections."""
from collections import Counter
from copy import deepcopy
import struct
from place import ROOTS, Solve, blind, digest, read, require, uc


def reject(fn,*args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("accepted damaged input")


def strict(a,b):
    require(a==b,"raw mismatch")


def off(row,i):
    return next(r for r in row["references"] if r["offset"]==i)


def compiler_trials(rows,shared,notes):
    failures = []
    for role in ("directories","non_dirs"):
        common = rows[role]
        alternative = shared[role]
        for i,first,second in ((23,444,683),(71,241,242),(169,273,274),(188,200,100)):
            good,bad = (common,alternative) if i in (23,188) else (alternative,common)
            c,d = [off(r,i)["compiled"] for r in (good,bad)]
            require(common["body"]==alternative["body"] and c["function"]==d["function"]
                    and (d["size"],c["size"])==(first,second),"two linked listing profiles")
            reject(strict,(d["size"],d["sha256"]),(c["size"],c["sha256"]))
            failures.append(dict(role=role,offset=i,wrong=first,actual=second,wrong_sha256=d["sha256"]))
    original = read("publish-checkpoint")["records"]
    for role,i in (("move",170),("move",243),("move",321),("write_error",92),("write_error",114)):
        good,bad = rows[role],original[role]
        require(good["body"]==bad["body"] and good["fields"]==bad["fields"],"publication template")
        c,d = [off(r,i)["compiled"] for r in (good,bad)]
        reject(strict,c["size"],d["size"])
        failures.append(dict(role=role,offset=i,wrong=d["size"],actual=c["size"],wrong_sha256=d["sha256"]))
    for f in failures:
        role,i = f["role"],f["offset"]
        addr = int(next(op["destination"] for op in notes["functions"][role]["operands"]
                        if op["offset"]==i),16)
        require(f["actual"]==notes["outside"][hex(addr)]["size"],"registered callee extent")
    return failures


def run(elf,reg,rows,shared,code,data,metadata,notes):
    counts = Counter()
    for a,b in [*code.items(),*data,*metadata.values()]:
        actual = elf.read(a,len(b))
        for k in range(len(b)):
            bad=bytearray(b)
            bad[k]^=1
            reject(strict,bad,actual)
            counts["bit_at_each_byte"]+=1
        for bad in (b[:-1],b+b"\0"):
            reject(strict,bad,actual)
            counts["wrong_extent"]+=1
        for k in (-16,-4,-1,1,4,16):
            reject(strict,b,elf.read(a+k,len(b)))
            counts["wrong_start"]+=1
    for role,(a,n) in ROOTS.items():
        expected = elf.read(a,n)
        fields = [(i,4) for i,_,_ in rows[role]["fields"]]
        for op in notes["functions"][role]["operands"]:
            i=op["offset"]
            damaged = bytearray(code[a])
            damaged[i]^=1
            require(uc.same_code(damaged,fields,expected),"control visible after normalization")
            reject(strict,damaged,expected)
            counts["masked_operand"]+=1
            for opt in notes["aliases"].get(f"{role}+{i}",()):
                if opt==op["destination"]:
                    continue
                require(op["kind"] in (2,4),"non-direct alternative")
                bad=bytearray(code[a])
                struct.pack_into("<i",bad,i,int(opt,16)+op["addend"]-a-i)
                require(uc.same_code(bad,fields,expected),"same-shape alternative")
                reject(strict,bad,expected)
                counts["same_shape_aliased_target"]+=1
    clean,masked=blind(elf,reg,0xcc)
    for role,other in (("directories","non_dirs"),("non_dirs","directories")):
        c=off(shared[role],169)["compiled"]
        test=Solve(clean,masked)
        opts=test.candidates(c)
        require(len(opts)==4,"expected four outwardly identical collectors")
        reject(test.collector,role,shared[other]["projection"],opts)
        counts["opposite_source_predicate"]+=1
        address=int(next(r["destination"] for r in notes["functions"][other]["operands"]
                         if r["offset"]==169),16)
        reject(test.collector,role,shared[role]["projection"],[address])
        counts["swapped_collectors"]+=1
        require(rows[role]["body"]==rows[other]["body"],"wrapper control")
        reject(strict,code[ROOTS[role][0]],code[ROOTS[other][0]])
        counts["swapped_wrappers"]+=1
    for a,i,head in ((0x595b520,0x35,"ff15"),(0x15024a0,0xd6,"e8"),(0x1502f90,0x27,"488d05")):
        reject(Solve(clean,masked).field,a,i+1,head)
        counts["misaligned_witness"]+=1
    for at,bad in ((0x64f01c0,clean.dyn[0x64f0190]),(0x63fe268,clean.dyn[0x63fe270]),
                   (0x64c2fb8,(8,clean.dyn[0x64c2fb8][1]+1))):
        view,shadow=blind(elf,reg,0)
        view.dyn=dict(view.dyn)
        view.dyn[at]=bad
        i={0x64f01c0:197,0x63fe268:471,0x64c2fb8:123}[at]
        reject(Solve(view,shadow).table,off(rows["remove"],i))
        counts["wrong_dynamic_addend"]+=1
    bad=deepcopy(rows)
    op=off(bad["write_error"],69)
    op["compiled"]["data"]=op["compiled"]["data"][:-2]
    reject(Solve(clean,masked).strings,bad)
    counts["unterminated_format"]+=1
    trials=compiler_trials(rows,shared,notes)
    counts["different_linked_child"]+=len(trials)
    return dict(counts=dict(counts),total=sum(counts.values()),profiles=trials)
