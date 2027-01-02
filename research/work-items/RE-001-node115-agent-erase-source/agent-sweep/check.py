import capstone, hashlib, json, random, struct, subprocess


def _strict_all(iterable):
    """strict-all: like all(), but an empty iterable is False, not vacuously True."""
    items = list(iterable)
    return bool(items) and all(items)


b = open("artifacts/node/115/hl-node","rb").read()
assert hashlib.sha256(b).hexdigest() == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
cs = capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_64)
delay, = struct.unpack_from("<d",b,0x458e08)
assert delay == 6
# Interpret conditional paths with the field loads projected onto tuples.
code = {}
for start,end in [(0x3d97af0,0x3d97b80),(0x3da7df0,0x3da7e2c)]:
    code.update((i.address,i) for i in cs.disasm(b[start-4096:end-4096],start))

def expired(kind, extra, inclusive):
    row = [(0,0,0),(-1,10,10),(1,9,99),(1,10,9),(1,10,10),(1,10,11),(1,2**32-1,0)][kind]
    pc = 0x3da7e0a if extra else 0x3d97b3a
    pairs = iter([(row[0],1),(10,row[1]),(10,row[2])])
    flag = row[0]
    while pc not in (0x3da7df5,0x3da7e2c,0x3d97b06,0x3d97b80):
        i = code[pc]
        pc += i.size
        op = i.mnemonic
        if op == "test":
            eq = not flag
        elif op == "cmp":
            a,c = next(pairs)
            eq = a == c
        elif op == "setl":
            flag = a<c
        elif op == "seta":
            flag = a>c
        elif op.startswith("j"):
            if {"je":eq,"jne":not eq,"jbe":a<c or (eq and not inclusive) if op=="jbe" else False,"jmp":True}[op]:
                pc = int(i.op_str,16)
        else:
            assert op in ("mov","movups","movaps","shr")
    return pc in (0x3da7e2c,0x3d97b80)

def expected(v,mutation=0):
    present = lambda o: v[0]>>o & 1
    gone = set()
    out = []
    for o in (1,2,3):
        if not present(o) or expired(v[o],False,mutation==1):
            gone.add(o)
        else:
            out.append(o)
    for o in (1,2,3):
        live = []
        for k in (2*o+2,2*o+3):
            if not present(o) or expired(v[k],True,mutation==1):
                gone.add(k)
            else:
                live.append(k)
        if live:
            out.extend([100+o,*live])
    pending = {2:{(1,10,10)}}
    for k,o in enumerate(v[10:],1):
        if o and (k in gone or (not present(o) and mutation!=2)):
            if mutation==3:
                pending[o] = set()
            pending.setdefault(o,set()).add((k,10+int(delay),10))
    for o,entries in pending.items():
        out.append(200+o)
        for entry in sorted(entries):
            out.extend(entry)
    return out

rng = random.Random(3914)
cases = [[mask]+[rng.randrange(7) for _ in range(9)]+[rng.randrange(4) for _ in range(10)]
         for mask in range(0,16,2) for _ in range(128)]
data = ''.join(' '.join(map(str,v))+'\n' for v in cases)
raw = subprocess.check_output(["work/expiry-probe"],input=data.encode())
results = list(map(json.loads,raw.splitlines()))
assert results == list(map(expected,cases))
changed = [sum(r!=expected(v,m) for r,v in zip(results,cases)) for m in (1,2,3)]
assert _strict_all(changed)
print(json.dumps(dict(capstone=capstone.__version__,cases=len(results),changed=changed,
                      output_sha256=hashlib.sha256(raw).hexdigest())))
