import capstone, datetime, hashlib, json, random, subprocess

b = open("artifacts/node/115/hl-node", "rb").read()
if not (hashlib.sha256(b).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
    raise AssertionError()
cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
def ins(pc):
    return next(cs.disasm(b[pc-4096:pc-4096+15], pc))
floor_delta = int(ins(0x2be412e).op_str.split(", ")[1], 0)
if not (floor_delta == 172800000):
    raise AssertionError()
# Follow the in-capacity head branch for each of the two retain loops.
def keep(value, floor, compact, inclusive):
    pc = 0x3d97a29 if compact else 0x3d97929
    if not (ins(pc).op_str == "qword ptr [rdi + r10*8], rdx"):
        raise AssertionError()
    j = ins(pc + ins(pc).size)
    if not (j.mnemonic == "jae"):
        raise AssertionError()
    dest = int(j.op_str, 16) if value > floor or (value == floor and not inclusive) else j.address+j.size
    if not (dest in (0x3d97940, 0x3d97980, 0x3d9792f, 0x3d97a33)):
        raise AssertionError()
    return dest in (0x3d97940, 0x3d97980)

rng = random.Random(3914)
cases = []
for day in [datetime.date(y,m,d) for y,m,d in [(1,1,1),(1969,12,31),(1970,1,3),(2000,2,29),(2100,3,1),(9999,12,31)]]:
    # Lower four packed calendar flags are masked at 0x2be40c6.
    date = day.year*8192 + day.timetuple().tm_yday*16
    for _ in range(64):
        sec, ns = rng.choice([0,59,86399]), rng.choice([0,999999,1000000,999999999])
        ms = (day.toordinal()-719163)*86400000+sec*1000+ns//1000000
        f = max(0, ms-floor_delta)
        pool = [0,max(f-1,0),f,f+1,2**64-1]
        rows = [rng.choices(pool,k=rng.randrange(7)) for _ in range(8)]
        cases.append((f"{date} {sec} {ns}",f,rows))

def expected(case, mutation=0):
    _, f, rows = case
    out = []
    compact = False
    for i, row in enumerate(rows):
        for at, n in enumerate(row):
            if keep(n,f,compact,mutation==1):
                tail = row[at:]
                if mutation == 2:
                    tail = [v for v in tail if v>=f]
                out.extend([i,len(tail),*tail])
                break
        else:
            compact = True
    return out

data = ''.join(date+''.join('|'+ ' '.join(map(str,row)) for row in rows)+'\n' for date,_,rows in cases)
raw = subprocess.check_output(["work/sweep-probe"], input=data.encode())
got = list(map(json.loads,raw.splitlines()))
if not (got == list(map(expected,cases))):
    raise AssertionError()
controls = [sum(r!=expected(c,m) for r,c in zip(got,cases)) for m in (1,2)]
if not (all(controls)):
    raise AssertionError()
print(json.dumps(dict(capstone=capstone.__version__, cases=len(got), rows=8*len(got),
    inclusive_and_filter_all=controls,output_sha256=hashlib.sha256(raw).hexdigest())))
