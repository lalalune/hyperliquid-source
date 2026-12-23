"""MIT. RE-010 #3925. Duplicate assertion through local cleanup, static only."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'reverse-reclaim-owner'))
from owner import Creation, x, SHA, check, words, T, Reader, KEY, OWNER
import foundation_lsda_call_site as lsda

image = x.load_image(expected=SHA)
print(SHA, sys.version.split()[0])
rel = image.relative()


def section(name):
    s = image.named[name]
    return image.blob[s['offset']:s['offset']+s['size']], s['address']


def metadata():
    _, frames = lsda.walk_eh_frame(*section('.eh_frame'))
    table, base = section('.gcc_except_table')
    for a, end, expected in [
        (0x285c7e0, 0x285d19b, [(0x285cbb8, 0), (0x285cc16, 0x285d17d)]),
        (0x366a620, 0x366ac91, [(0x366ac38, 0x366ac71)]),
        (0x1680e60, 0x1680e72, []), (0x1680e80, 0x1680eac, []),
        (0x5c826c0, 0x5c826dd, [])
    ]:
        check(image.exact_fde(a) == (a,end), 'extent')
        f, = [r for r in frames if r['entry']==a]
        print('FDE',hex(a),hex(end),f['lsda'])
        if not expected:
            check(f['lsda'] is None, 'wrapper LSDA')
            continue
        data = lsda.decode_lsda(table,f['lsda']['value'],base)
        check(data['header']['lpstart_value'] is None,'LPStart')
        print(data['header']['header_bytes_hex'],data['call_site_table_bytes_hex'])
        for site, pad in expected:
            c, = [r for r in data['call_sites']
                  if 0 <= site-a-r['start_offset'] < r['byte_length']]
            start = a+c['start_offset']
            dest = int(c['landing_pad'],16)
            print(hex(site),hex(start),hex(start+c['byte_length']),hex(dest),c['action'])
            check((a+dest if dest else 0)==pad and not c['action'],'landing')
    for slot, dest in [(0x64e6a48,0x366a620),(0x64df730,0x1680e60),
                       (0x64df6b8,0x1680e80),(0x64e1f30,0x5c826c0),
                       (0x64df4a0,0x635de30),(0x64ec5d8,0x5c78380)]:
        check(rel[slot]==dest,'slot')
        print(hex(slot),*map(hex,image.exact_fde(dest)))
    at = image.offset(0x79d1f1)
    check(image.blob[at:at+85]==b'assertion failed: self.sub_account_to_master.insert(sub_account_user, user).is_none()', 'message')
    check(image.location(0x6468aa8,rel)==('l1/src/sub_account.rs',75,13),'location')


def follow(rig, pc, stop):
    for _ in range(40):
        row = x.decode(rig.read_code,pc)
        if pc == stop:
            return row
        pc = x.Machine.step(rig,row)
    raise ValueError('no handoff')


def trace(cap, patch=None):
    rig = Creation(image,patch)
    rig.create(32,[14,30],1,False)
    m, r = rig.memory, rig.regs
    for slot in (0x64df730,0x64df6b8,0x64e1f30,0x64df4a0):
        m.statics[slot] = rel[slot]
    rig.real.update([0x1680e60,0x1680e80,0x5c826c0])
    before = bytes(m.heap)
    sp = r[x.RSP]
    row = follow(rig,0x366ac25,0x5c826d7)
    check(row.op=='calli' and row.a[4]==0x64ec5d8,'dispatch')
    pair = r[x.RDI]
    info = m.read(pair+16,8)
    args = m.read(info,8)
    check(m.bytes_at(pair,16)==m.bytes_at(info,16) and
          m.bytes_at(info+8,10)==words(0x6468aa8)+b'\x01\x00','info')
    check(m.bytes_at(args,16)==words(0x79d1f1,171),'arguments')
    print('panic',m.bytes_at(pair,24).hex(),m.bytes_at(info,18).hex(),m.bytes_at(args,16).hex())
    # Synthetic landing context. No native unwinder or panic handler.
    r[x.RSP],r[x.RAX],r[x.R12] = sp,0x110011,cap
    m.put_bytes(sp+8,words(T+12000))
    drops = []
    rig.slots[0x635de30] = lambda machine: drops.append(tuple(machine.regs[i] for i in (x.RDI,x.RSI,x.RDX)))
    row = follow(rig,0x366ac71,0x366ac8c)
    check(row.op=='call' and row.target==0x63f0a50 and r[x.RDI]==0x110011,'resume')
    check(drops==([(T+12000,cap,0)] if cap else []),'release')
    check(m.heap==before,'heap changed')
    print('capacity',cap,'drops',drops,'resume',hex(r[x.RDI]))
    Reader(rig).query('owner',KEY,OWNER,[0,1])


metadata()
for cap in (0,1,97):
    trace(cap)
for addr, old, new, reason in [(0x1680e68,1,0,'arguments'),(0x1680ea0,1,0,'info'),
                               (0x366ac77,0x74,0x75,'release')]:
    check(image.blob[image.offset(addr)]==old,'anchor')
    try:
        trace(97,{addr:new})
    except ValueError as e:
        check(str(e)==reason,str(e))
        print('rejected',hex(addr),old,new,reason)
    else:
        raise ValueError('missed control')
