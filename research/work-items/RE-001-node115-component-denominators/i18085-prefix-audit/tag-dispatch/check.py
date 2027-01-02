"""Recover both field dispatch tables in each ScheduleCancel caller."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import runpy
import struct

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    ctx = runpy.run_path(str(parent/'caller-branches/check.py'))
if not (log.getvalue() == (parent/'caller-branches/raw.log').read_text()):
    raise AssertionError()
t = ctx['target']
print(log.getvalue().splitlines()[0], 'caller comparisons replayed')
for s, string, blob, wrapper, unknown in [
        (0x2024570,0x2888ab0,0x2888920,0x28453e0,0x2cf1270),
        (0x3a7d0d0,0x445c3e0,0x445c310,0x43e9950,0x45a8ef0)]:
    raw = t.read('.text',s,1836)
    c = {i.address-s:i for i in t.md.disasm(raw,s)}
    masks = ctx['records'][s]['relocations']
    print(hex(s),hex(t.fde[s]['fde']),t.sha256(raw).hexdigest())
    for k,i in c.items():
        if any(a <= k < b for a,b in [(136,149),(474,602),(690,798),(822,868),
                                      (1060,1201),(1248,1333),(1401,1430),(1495,1520)]):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
    def edge(k, op, dest):
        if not (c[k].mnemonic == op and c[k].operands[0].imm == dest):
            raise AssertionError()
        if op == 'call':
            if not (dest in t.fde and any(m['offset']==k+1 for m in masks)):
                raise AssertionError()
    for n,(load,base,first,four,tail) in enumerate([
            (136,586,602,798,[822,690,749,733]),
            (1060,1185,1201,1307,[1401,1248,1277,1261])]):
        if not (raw[load:load+7] == bytes.fromhex('0fb64d')+bytes([64*n])+bytes.fromhex('83f916')):
            raise AssertionError()
        edge(load+7,'je' if n else 'jne',s+(154 if n else 474))
        if not (raw[base-13:base-6].hex()=='89caffca83fa0e'):
            raise AssertionError()
        edge(base-6,'ja',s+1542)
        if not (raw[base+7:base+16].hex()=='486314974801faffe2'):
            raise AssertionError()
        table = t.rip(c[base],'rdi')
        if not (any(m['offset']==base+3 for m in masks)):
            raise AssertionError()
        def entries(addr):
            return [addr+x-s for x in struct.unpack('<15i',t.read('.rodata',addr,60))]
        expected = [first,1542,1542,four]+[1542]*7+tail
        if not (entries(table)==expected and all(x in c for x in expected)):
            raise AssertionError()
        print(hex(table),t.read('.rodata',table,60).hex(),[hex(s+x) for x in expected])
        # Redirect to the other valid table. Both sets land on instructions.
        other = table + (60 if not n else -60)
        bad = bytearray(raw)
        struct.pack_into('<i',bad,base+3,other-(s+base+7))
        if not (t.compare(ctx['src'],bad,masks)['relocation_qualified']):
            raise AssertionError()
        if not (all(x in c for x in entries(other)) and entries(other)[11:] != tail):
            raise AssertionError()
        print('masked redirect',hex(other),'valid boundaries, wrong tags 12..15')
        bad[base-7] = 15
        if not (not t.compare(ctx['src'],bad,masks)['relocation_qualified']):
            raise AssertionError()
        print('upper bound 16 rejected')
    for k,dest in [(739,blob),(775,blob),(1254,string),(1267,blob),(1297,wrapper),
                   (1409,string),(726,unknown),(1515,unknown)]:
        edge(k,'call',dest)
    for k in (700,834):
        i=c[k]
        if not (i.mnemonic=='cmp' and t.read('.rodata',i.address+i.size+i.disp,4)==b'time'):
            raise AssertionError()
    if not (c[690].op_str=='rax, 4' and c[822].op_str=='rsi, 4'):
        raise AssertionError()
    edge(694,'jne',s+708)
    edge(706,'je',s+807)
    edge(826,'jne',s+1495)
    edge(840,'jne',s+1495)
    print('inline checks time, mismatch helper',hex(unknown))
