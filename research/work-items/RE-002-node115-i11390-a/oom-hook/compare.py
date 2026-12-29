"""Bind the byte Vec OOM route to stderr, style dispatch and guard cleanup."""
import json
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from runpy import run_path
from struct import pack
from io import BytesIO
from subprocess import check_output
from elftools.elf.elffile import ELFFile

root = Path(__file__).resolve().parent.parent
prior = root/'vec-error'
with redirect_stdout(StringIO()) as log:
    old = run_path(str(prior/'compare.py'))
require, code, node, digest, ctx, rel, check, fde, md, bss = (
    old[k] for k in 'require code node digest ctx rel check fde md bss'.split())
require(log.getvalue()==(prior/'offline.log').read_text(encoding="utf-8"))
print('RE-002 #11390 Linux x86-64 #115',digest(node),'vec-error',digest(log.getvalue().encode()))
base = root.parent/'RE-002-node115-thinlto-std-vendor-census'
rows = json.loads((base/'census.json').read_bytes())['records']
blob = (base/'bodies.bin').read_bytes()
sections = ctx['sections']


def place(pc, section, bindings):
    row, = [r for r in rows if r['start']==pc]
    end = fde[pc]['end']
    require(row['end']==end and row['crate']=='std' and row['sysroot'])
    require(sections[section].name.endswith(row['symbol'].split('.llvm.')[0]))
    offset = row['source_offset']
    raw = blob[offset:offset+end-pc]
    require(digest(raw)==row['source_body_sha256'] and digest(code(pc))==row['target_body_sha256'])
    print('THIN',hex(pc),hex(end),row['cgu'],row['symbol'],offset,digest(raw))
    print('RLIB',section,len(sections[section].data()),'THIN',len(raw))
    placed = bytearray(raw)
    for r,(kind,a) in zip(row['relocations'],bindings,strict=True):
        k = r['offset']
        require((r['kind'],r['width'],r['addend'])==(kind,4,-4) and placed[k:k+4]==bytes(4))
        placed[k:k+4] = pack('<i',a-pc-k-4)
        print('FIELD',k,kind,hex(a))
    check('CODE',raw,placed,code(pc))
    ops = {x.address:x for x in md.disasm(placed,pc)}
    require(sum(x.size for x in ops.values())==len(raw))
    for x in ops.values():
        print(hex(x.address),x.bytes.hex(),x.mnemonic,x.op_str.rstrip() or '-')
    return raw, ops


pc = 0x5c9ad9a
require(rel(0x64ec6a0)==pc and rel(0x64c3888+72)==0x5cad560)
for a,dest in [(0x64df6c8,0x1689420),(0x64ec6a8,0x5c9d130),
               (0x64ec928,0x5c9af30),(0x64ec6b0,0x5ca58d0)]:
    require(rel(a)==dest)
flag = 0x650005a
require(bss['sh_addr']<=flag<bss['sh_addr']+bss['sh_size'])
require(sections[3468]['sh_size']==1 and sections[3468]['sh_type']=='SHT_NOBITS')
write = [(4,0x5cad560),(4,0x5c731f0)]
unlock = [(2,0x6500080),(4,0x5c74d60)]
display = [(9,0x64ec6b0),(2,0x43b857)]+write
table = 0x948708
bindings = ([(2,flag),(9,0x64df6c8),(2,0x4443c8)]+write+
            [(9,0x64df6c8),(2,0x430e1e)]+write+
            [(9,0x64ec6a8),(9,0x64ec928),(2,table)]+display*2+
            [(2,0x949141)]+write+unlock*2+[(4,0x63f0a50)])
raw, ops = place(pc,1312,bindings)
require(ops[pc+21].operands[0].imm==pc+81 and ops[pc+76].operands[0].imm==pc+322)
require(raw[11:17]==bytes.fromhex('b00186050000'))
# Cross-check all object references apart from the two guard addresses
# materialized by ThinLTO after propagation of lock's return value.
literals = {}
for r,(kind,a) in zip(ctx['rel'][1312].iter_relocations(),
                      [b for b in bindings if b[1]!=0x6500080],strict=True):
    s = ctx['symbol'](r)
    i = s['st_shndx']
    require((r['r_info_type'],r['r_addend'])==(kind,-4))
    print('REFERENCE',r['r_offset'],i,s.name or sections[i].name,hex(a))
    if i in (2747,2915):
        n = s['st_size'] or sections[i]['sh_size']
        text = sections[i].data()[s['st_value']:][:n]
        check('FORMAT',text,text,node[a:a+n])
        literals[a] = text
    elif i=='SHN_UNDEF':
        if kind==4:
            require(s.name=='_Unwind_Resume')
        else:
            alias = old['v']['std']['linked'](0x1689420,'sysroot-shared-bindings')
            lib, = old['lib'].glob('libcore-*.rlib')
            member, = [m for m in check_output(['ar','t',lib]).decode().splitlines() if m.endswith('.o')]
            objdata = check_output(['ar','p',lib,member])
            core = ELFFile(BytesIO(objdata))
            syms = core.get_section_by_name('.symtab')
            def extent(name):
                sym, = syms.get_symbol_by_name(name)
                return tuple(sym[k] for k in ('st_shndx','st_value','st_size'))

            print('ALIAS',member,digest(objdata),extent(s.name),extent(alias))
            require(alias!=s.name and extent(s.name)==extent(alias) and extent(alias)[2]==266)
    else:
        require(a=={3468:flag,2710:0x5cad560,109:0x5c731f0,1422:0x64ec6a8,
                    1321:0x64ec928,1314:table,1708:0x64ec6b0,186:0x5c74d60}[i])
require(literals[0x43b857]==b'\xc0\0' and len(literals[0x949141])*2+1==ops[0x5c9aeb7].operands[1].imm)
for a in (0x430e1e,0x4443c8):
    msg = literals[a]
    k = 1+msg[0]
    require(msg[k]==192 and k+3+msg[k+1]==len(msg) and msg[-1]==0)
    for size in (1,2**63-1):
        line = msg[1:k]+str(size).encode()+msg[k+2:-1]
        require(line.startswith(b'memory allocation of '+str(size).encode()+b' bytes failed\n'))
        require((b'skipping backtrace' in line)==(a==0x4443c8))
        print('PROJECT',hex(a),line)
# Recover switch destinations from the compiled blocks and validate the
# relocation ordering separately against non-LTO libstd.
def blocks(buf, guard):
    return [buf.index(bytes.fromhex(p)) for p in ('c645'+guard+'00','c645'+guard+'01')]


obj = sections[1312].data()
for k,r in enumerate(ctx["rel"][1314].iter_relocations()):
    require((r["r_offset"],r["r_info_type"],ctx["section"](r))==(4*k,2,1312))
old_offsets = [r['r_addend']-r['r_offset'] for r in ctx['rel'][1314].iter_relocations()]
require(old_offsets==[177,229,281,314])
starts = blocks(raw,'e0')+[raw.index(bytes.fromhex('488d3500000000488d7defba')),raw.index(bytes.fromhex('0fb6f3488d3d'))]
require(all(pc+k in ops for k in starts))
image = b''.join(pack('<i',pc+k-table) for k in starts)
require(image!=b''.join(pack('<i',pc+k-table) for k in old_offsets))
check('SWITCH',sections[1314].data(),image,node[table:table+16])
print('ARMS',old_offsets,[hex(pc+k) for k in starts])
# LSDA call site begins at the style query, ends after final Result drop.
def uleb(n):
    return bytes([n]) if n<128 else bytes([128+n%128])+uleb(n>>7)


def cleanup(buf,begin,end,landing):
    fields = (0,begin,0,0,begin,end-begin,landing,0,end,len(buf)-end,0,0)
    sites = b''.join(map(uleb,fields))
    print('SITES',fields)
    return (b'\xff\xff\x01'+uleb(len(sites))+sites).ljust(24,b'\0')


require(cleanup(obj,152,old_offsets[-1],337)==sections[1316].data())
landing = raw.index(bytes.fromhex('4989c60fb6f3'))
begin = ops[0x5c9ae2b].address-pc
require(ops[pc+begin].mnemonic=='call' and ops[pc+landing].mnemonic=='mov')
pred = cleanup(raw,begin,starts[-1],landing)
a = fde[pc]['lsda']
print('LSDA',hex(a),'landing',hex(pc+landing))
check('CLEANUP',sections[1316].data(),pred,node[a:a+len(pred)])
