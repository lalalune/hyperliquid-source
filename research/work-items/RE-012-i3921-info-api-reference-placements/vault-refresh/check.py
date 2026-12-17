import hashlib, json, struct, subprocess, sys
sys.path.insert(0,'research/work-items/RE-012-node115-vault-summaries-cache-read')
import emulate as E
import x86_115 as X

blob = X.BINARY.read_bytes()
assert hashlib.sha256(blob).hexdigest() == X.SHA256
img = X.Image(blob)
assert img.fde(0x29694b4) == (0x2969340,0x29698c1)
for site,size in [(0x29694b4,9),(0x2969610,5),(0x2ed7922,6),(0x2ed7a47,13)]:
    a,b = img.fde(site)
    off = img.offset(site)
    print(hex(a),hex(b),hex(site),hex(off),blob[off:off+size].hex())

def branch(old,new,patch=None):
    m = X.Machine(img,patch)
    m.regs[X.RAX],m.regs[12] = old,new
    pc = 0x29694b4
    for _ in range(2):
        pc = m.step(X.decode(m.read_code,pc))
    assert pc in (0x29694bd,0x2969615)
    return pc == 0x29694bd

emu = E.Emulator(img)
lines, records, bits, expected = [], [], [], []
for i,c in enumerate(E.builder_cases()):
    got = emu.build(c)
    t = emu.unix_millis(c['date'])
    assert t == got['create_time_millis']
    lines.append(f"row {c['equity']} {t}")
    bits.append('%016x'%got['tvl_bits'])
    value = struct.unpack('<d',struct.pack('<Q',got['tvl_bits']))[0]
    records.append(dict(leader=bytes([1+i%2])*20,vault=bytes([160+i])*20,
        relationship=(0,0,0,0),tvl=value,closed=i%2,create_time_millis=t))

def wire(i):
    r = records[i]
    amount = format(r['tvl'],'.10f').rstrip('0')
    return dict(name=f'v{i}',vaultAddress='0x'+r['vault'].hex(),leader='0x'+r['leader'].hex(),
        tvl=amount+'0' if amount.endswith('.') else amount,isClosed=bool(i%2),
        relationship={'type':'normal'},createTimeMillis=r['create_time_millis'])

cache = []
changes = flipped = 0
for ids in ['','0','8','87','12','012345678','876543210','345','456','', '6','5','01','']:
    update = branch(len(cache),len(ids))
    flipped += update != branch(len(cache),len(ids),{0x29694b8:0x85})
    if update:
        changes += 1
        cache = list(map(int,ids))
    print(ids or '-', 'replace' if update else 'keep', cache)
    for date in E.DATES:
        now, cutoff = emu.unix_millis(date),emu.cutoff(date)
        for tag in range(4):
            addr = bytes([tag])*20
            query = dict(type='vaultSummaries')
            if tag:
                query['leader']='0x'+addr.hex()
            chosen = emu.select([records[i] for i in cache],(int(bool(tag)),addr),cutoff)
            body = json.dumps([wire(cache[i]) for i in chosen],separators=(',',':'))
            lines.append('request %s %d %s'%(ids or '-',now,json.dumps(query,separators=(',',':'))))
            expected.append(','.join(bits[i] for i in cache)+'|'+body)
assert flipped == 14
for exe in sys.argv[1:]:
    out = subprocess.check_output([exe],input='\n'.join(lines)+'\n',text=True)
    for n,(a,b) in enumerate(zip(out.splitlines(),expected,strict=True)):
        assert a == b,(n,a,b)
    print(json.dumps(dict(passed=len(expected),total=len(expected),replacements=changes,
        mutated_branches=flipped,sha256=hashlib.sha256(out.encode()).hexdigest())))
