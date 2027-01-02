"""Compare the direct and delegated cleanup paths for Content byte tags."""
from contextlib import redirect_stdout
from pathlib import Path
import io
import runpy

from foundation_lsda_call_site import decode_lsda

parent = Path(__file__).resolve().parents[1]
with redirect_stdout(io.StringIO()) as log:
    ctx = runpy.run_path(str(parent/'tag-dispatch/check.py'))
if not (log.getvalue() == (parent/'tag-dispatch/raw.log').read_text()):
    raise AssertionError()
t = ctx['t']
print(log.getvalue().splitlines()[0], 'dispatch replayed')
section = t.secs['.gcc_except_table']
va = section['address']
gcc = t.read('.gcc_except_table', va, section['size'])

def route(table, k):
    row, = [r for r in table['call_sites'] if r['start_offset'] <= k
            < r['start_offset'] + r['byte_length']]
    return int(row['landing_pad'], 16), row['action']

for s, blob, wrapper, content, mapping in [
        (0x2024570, 0x2888920, 0x28453e0, 0x21d8eb0, 0x21dc080),
        (0x3a7d0d0, 0x445c310, 0x43e9950, 0x3b62630, 0x3b65110)]:
    raw = t.read('.text', s, 1836)
    c = {i.address-s:i for i in t.md.disasm(raw,s)}
    a = t.fde[s]['lsda']
    table = decode_lsda(gcc,a,va)
    if not (table['header']['lpstart_encoding']==255):
        raise AssertionError()
    if not (len(table['call_sites'])==24):
        raise AssertionError()
    print('caller',hex(s),'fde',hex(t.fde[s]['fde']),'lsda',hex(a),
          gcc[a-va:a-va+148].hex())
    print('callsites',table['call_sites'])
    if not (c[1029].mnemonic=='ret' and c[1684].mnemonic=='mov'):
        raise AssertionError()
    for k,i in c.items():
        if k>=1684 or k in (739,775,1267,1297,1029):
            print(k,hex(i.address),i.bytes.hex(),i.mnemonic,*([i.op_str] if i.op_str else []))
    for k,dest,pad,action in [(739,blob,1728,0),(775,blob,1702,0),
            (1267,blob,1728,0),(1297,wrapper,1804,0),
            (1736,content,1743,1),(1817,mapping,1830,1)]:
        if not (c[k].mnemonic=='call' and c[k].operands[0].imm==dest):
            raise AssertionError()
        if not (route(table,k)==route(table,k+c[k].size-1)==(pad,action)):
            raise AssertionError()
        print('site',hex(s+k),'target',hex(dest),'landing',hex(s+pad),'action',action)
    for k,dest in [(1713,1809),(1726,1809),(1741,1809),(1804,1806)]:
        if not (c[k].mnemonic==('je' if k==1713 else 'jmp')):
            raise AssertionError()
        if not (c[k].operands[0].imm==s+dest):
            raise AssertionError()
    for k in (1702,1728,1806):
        if not (c[k].op_str=='rbx, rax'):
            raise AssertionError()
    if not (c[1705].op_str=='rsi, qword ptr [rsp + 0x60]'):
        raise AssertionError()
    if not (c[1710].mnemonic=='test' and c[1710].op_str=='rsi, rsi'):
        raise AssertionError()
    if not (c[1731].op_str=='rdi, [rsp + 0x38]' and c[1809].op_str=='rdi, [rsp + 0x80]'):
        raise AssertionError()
    if not (c[1822].op_str=='rdi, rbx' and c[1825].operands[0].imm==0x63f0a50):
        raise AssertionError()
    for k,slot,dest in [(1720,0x64df4a0,0x635de30),(1743,0x64df4c0,0x1680cab),
                        (1830,0x64df4c0,0x1680cab)]:
        i=c[k]
        if not (i.mnemonic=='call' and i.address+i.size+i.disp==slot):
            raise AssertionError()
        if not (t.slots[slot]==(8,dest) and dest in t.fde):
            raise AssertionError()
        print('relative',k,hex(slot),hex(dest))
    # Replace one ULEB landing with a different valid instruction boundary.
    block=gcc[a-va:a-va+148]
    if not (block.count(bytes.fromhex('a60d'))==1):
        raise AssertionError()
    pos=a-va+block.index(bytes.fromhex('a60d'))
    bad=bytearray(gcc)
    bad[pos:pos+2]=bytes.fromhex('8c0e')
    changed=decode_lsda(bytes(bad),a,va)
    if not (route(changed,775)==route(table,1297)==(1804,0)):
        raise AssertionError()
    if not (route(table,779)==(1702,0)):
        raise AssertionError()
    if not (not any(r['start_offset']<=780<r['start_offset']+r['byte_length']
                   for r in table['call_sites'])):
        raise AssertionError()
    print('LSDA only',hex(va+pos),'a60d -> 8c0e redirects +775 to wrapper pad; +780 uncovered')
