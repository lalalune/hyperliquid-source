"""Bind both DisplayBacktrace tables and predict two cleanup records."""
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path

prior = Path(__file__).resolve().parent.parent/'panic-backtrace'
with redirect_stdout(StringIO()) as log:
    e = run_path(str(prior/'compare.py'))
require, digest, compare, ctx, sections, rel, body, delta, node, uleb = (
    e[k] for k in 'require digest compare ctx sections rel body delta node uleb'.split())
old = e['env']['old']
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 #115',digest(node),'parent',digest(log.getvalue().encode()))


def linked(pc,i,packet):
    name = old['linked'](pc,packet)
    require(sections[i].name.endswith(name))
    print('TEXT',hex(pc),body(pc).hex())


def table(i,a,expected):
    raw = sections[i].data()
    k = a-old['base']
    require(len(raw)==40 and k>=0)
    compare(old['area'][k:k+40],raw,range(40))
    rows = sorted((x-a,t,v) for x,t,v in old['dyn'] if a<=x<a+40)
    refs = sorted(rel[i].iter_relocations(),key=lambda r:r['r_offset'])
    require(len(refs)==len(rows)==len(expected))
    print('TABLE',i,hex(a),raw.hex())
    for r,(off,t,v),(j,pc) in zip(refs,rows,expected):
        require((r['r_offset'],r['r_info_type'],r['r_addend'],ctx['section'](r))==
                (off,1,0,j) and (t,v)==(8,pc))
        print('R_X86_64_64 -> RELATIVE',off,j,hex(pc),sections[j].name)
    require(rows[-1][2]!=rows[-2][2])


def edge(pc,k,a):
    compare(body(pc)[k:k+4],delta(a-pc-k-4),range(4))
    print('EDGE',hex(pc+k),hex(a))


def cleanup(i,pc,start,stop,pad):
    def encode(code):
        begin = code.index(bytes.fromhex(start))
        landing = code.index(bytes.fromhex(pad))
        end = code.index(bytes.fromhex(stop)) if stop else begin+8
        require(begin<end<=landing<len(code))
        prefix = (0,begin,0,0) if i==1708 else ()
        fields = prefix+(begin,end-begin,landing,0,end,len(code)-end,0,0)
        sites = b''.join(uleb(x) for x in fields)
        return b'\xff\xff\x01'+uleb(len(sites))+sites+bytes((-len(sites))%4)
    off, = [k for k,x in ctx['refs'].items() if ctx['symbol'](x)['st_shndx']==i]
    source = sections[ctx['section'](ctx['refs'][off+9])].data()
    compare(source,encode(sections[i].data()),range(len(source)))
    a = ctx['frames'][pc]['lsda']
    pred = encode(body(pc))
    require(source!=pred)
    compare(node[a:a+len(pred)],pred,range(len(pred)))
    print('LSDA',hex(pc),hex(a),source.hex(),pred.hex())


fmt = 0x5ca58d0
linked(fmt,1708,'std-vtable')
require(ctx['writers'][0x64ec6b0]==fmt)
for k,a in [(172,0x64c3a08),(289,0x64c3a30),(300,0x5ca53b0),(310,0x64ec860)]:
    edge(fmt,k,a)
require(ctx['slots']['_Unwind_Backtrace']==[0x64ec860])
for k,a in [(113,0x949c35),(381,0x949c46)]:
    edge(fmt,k,a)
    e['literal'](1708,113 if k==113 else 384,a)
table(3290,0x64c3a08,[(200,0x5c743a0),(555,0x5c82450),(504,0x5c817c0)])
table(3292,0x64c3a30,[(558,0x5c824e0),(506,0x5c817e0)])
linked(0x5c82450,555,'sysroot-thin')
edge(0x5c82450,65,0x5c9d050)
for k in (87,123):
    edge(0x5c82450,k,0x64df4a0)
require(ctx['writers'][0x64df4a0]==0x635de30)
print('DROP extent negative',sections[200].data().hex(),body(0x5c743a0).hex())
require((len(sections[200].data()),len(body(0x5c743a0)))==(24,21))
edge(0x5c743a0,16,0x64df4a0)
bindings = e['bindings'] | {1420:(4,0x5c9d050),506:(4,0x5c817e0),
    '_Unwind_GetIP':(9,0x64ec638),2851:(2,0x64c2f50),33:(4,0x5c6c280),1078:(4,0x5c903d0)}
require(ctx['slots']['_Unwind_GetIP']==[0x64ec638])
for pc,i in [(0x5c817c0,504),(0x5c824e0,558),(0x5c817e0,506)]:
    old['place'](pc,i,bindings)
linked(0x5ca53b0,1610,'std-table')
compare(body(0x5ca53b0)[31:34],bytes.fromhex('ff5020'),range(3))
cleanup(1708,fmt,'488d35','84c075','4889c3488b75b8')
cleanup(555,0x5c82450,'4889c7e8',None,'4989c7')
print('PASS two tables, five slots, cleanup shifts and corruption controls')
