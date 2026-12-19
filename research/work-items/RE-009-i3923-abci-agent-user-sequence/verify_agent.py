"""Check the agent_to_user sequence against the pinned ELF and two independent compiler outputs."""
import json
from pathlib import Path
import struct
import sys
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
BASE = Path('research/work-items/RE-009-i3923-abci-priority-tracker-field')
sys.path.insert(0,str(BASE))
from verify_pt import Target, SHA, functions, frame, sha, operands, require, compare

VA = 0x4152840
N = 1270
ROLES = {
    0x3d50270:'write_array_len',
    0x6355830:'_rjem_malloc', 0x635de30:'_rjem_sdallocx',
    0x41cf6c0:'SerializeTuple$GT$17serialize_element',
    0x41ce910:'SerializeTuple$GT$17serialize_element',
    0x41d0a90:'SerializeTuple$GT$17serialize_element',
    0x41d38e0:'SerializeTuple$GT$17serialize_element',
    0x41d3f60:'SerializeTuple$GT$3end', 0x41d4150:'SerializeTuple$GT$3end',
    0x43bd910:'do_reserve_and_handle', 0x41acea0:'SerializeSeq$GT$3end',
    0x6481ff8:'.data.rel.ro.', 0x1681da0:'panic_const_add_overflow',
    0x141e264:'raw_vec12handle_error', 0x63f0a50:'_Unwind_Resume',
}


def find(paths):
    item, = [x for x in functions(paths,'11collect_seq') if 'rmp_serde' in x[0]
             and sum('SerializeTuple$GT$17serialize_element' in label for _,label in x[2])==4
             and len(x[2])==20]
    return item


def metadata(t,paths,name,loc):
    path, = [p for p in paths if loc.encode() in p.read_bytes() and name.encode() in p.read_bytes()]
    with path.open('rb') as f:
        e = ELFFile(f)
        syms = e.get_section_by_name('.symtab')
        def section(r):
            return syms.get_symbol(r['r_info_sym'])['st_shndx']

        sym, = [s for s in syms.iter_symbols() if s.name==name and s['st_size']]
        require(e['e_type']=='ET_REL' and sym['st_info']['type']=='STT_FUNC','compiler function')
        rels = list(e.get_section_by_name('.rela.eh_frame').iter_relocations())
        pc, = [r for r in rels if section(r)==sym['st_shndx']]
        data = e.get_section_by_name('.eh_frame').data()
        o = pc['r_offset']-8
        c = o+4-struct.unpack_from('<I',data,o+4)[0]
        per, = [r for r in rels if r['r_offset']==c+19]
        exc, = [r for r in rels if r['r_offset']==o+17]
        require(all(r['r_info_type']==2 and r['r_addend']==0 for r in (per,exc,pc)),'unwind PC32')
        require(syms.get_symbol(per['r_info_sym']).name=='DW.ref.rust_eh_personality','personality')
        lsda = e.get_section(section(exc))
        require(lsda.name=='.gcc_except_table.'+name,'exception table')
        row = t.fdes[VA]
        got = 0x64efa28
        require(t.relative[got]==0x5cad7b0 and len(t.body(t.relative[got]))>0,'personality target')
        cie, fde = (frame(lambda p,n:data[p:p+n],p) for p in (c,o))
        a,b = bytearray(cie),bytearray(fde)
        struct.pack_into('<i',a,19,got-row['cie']-19)
        struct.pack_into('<Ii',b,4,row['fde']+4-row['cie'],VA-row['fde']-8)
        struct.pack_into('<i',b,17,row['lsda']-row['fde']-17)
        require(a==frame(t.read,row['cie']) and b==frame(t.read,row['fde']),'placed frames')
        table = lsda.data()
        require(table[:3]==bytes.fromhex('ffff01') and table[3]<128,'LSDA encoding')
        n = 4+table[3]
        require(n==57 and table[:n]==t.read(row['lsda'],n) and not any(table[n:]),'LSDA')
        obj = e.get_section_by_name(loc).data()
        ptr, = list(e.get_section_by_name('.rela'+loc).iter_relocations())
        require(ptr['r_offset']==0 and ptr['r_addend']==0 and ptr['r_info_type']==1,'location pointer')
        pathdata = e.get_section(section(ptr)).data()
        start = syms.get_symbol(ptr['r_info_sym'])['st_value']
        pathdata = pathdata[start:].split(bytes(1),1)[0]
        require(obj==struct.pack('<QQII',0,len(pathdata),527,17) and pathdata.endswith(b'rmps/src/encode.rs'),
                'local overflow site')
        require(t.read(0x6481ff8,24)==struct.pack('<QQII',0,61,525,17) and
                t.read(t.relative[0x6481ff8],61).endswith(b'rmp-serde/src/encode.rs'),'native overflow site')
        return dict(placed_cie=a.hex(),placed_fde=b.hex(),lsda=table[:n].hex(),
                    object_location=[527,17],native_location=[525,17],personality_slot=got)


def extract(t,root):
    paths = sorted((root/'base').glob('app-*.rcgu.o'))
    name,code,refs = find(paths)
    loc, = [s for r,s in refs if r['kind']==2 and s.startswith('.data.rel.ro.')]
    info = metadata(t,paths,name,loc)
    syms = {}
    for token in ('SerializeTuple$GT$17serialize_element',
                  'SerializeTuple$GT$3end','write_array_len','do_reserve_and_handle',
                  'SerializeSeq$GT$3end'):
        for s,b,f in functions(paths,token):
            syms[s]=(b,[r for r,_ in f])
    direct = {}
    native = t.body(VA)
    external = operands(t.disassemble(VA,native),VA,VA+N)
    slots = [r for r,_ in refs]
    require(len(slots)==20 and list(external)==[r['offset'] for r in slots],'relocation coverage')
    bindings = []
    names = {}
    for r,s in refs:
        off = r['offset']
        ins,x = external[off]
        dest = t.relative[x] if r['kind']==9 else x
        require(r['addend']==-4 and r['width']==4 and code[off:off+4]==bytes(4),'RELA')
        require(ins.mnemonic==('lea' if dest==0x6481ff8 else 'call'),'slot instruction')
        # One compiler element symbol per serializer serves two equivalent node bodies.
        canonical = {0x41d0a90:0x41cf6c0,0x41d38e0:0x41ce910}.get(dest,dest)
        require(ROLES[dest] in s and names.setdefault(s,canonical)==canonical and
                r['kind']==(2 if ins.mnemonic=='lea' else 9 if dest!=x else 4),'role')
        bindings.append(dict(offset=off,site=ins.address,role=ROLES[dest],address=x,target=dest))
        if r['kind']==4 and s!='_Unwind_Resume':
            b,rel = syms[s.removeprefix('.text.')]
            body = t.body(dest)
            cmp = compare(b,body,rel) if len(b)==len(body) else None
            direct[hex(dest)] = dict(code=b.hex(),slots=rel,target_sha256=sha(body),
                                     native_length=len(body),comparison=cmp)
    require([r['target'] for r in bindings]==[
        0x3d50270,0x6355830,0x3d50270,0x41d0a90,0x41cf6c0,0x41d3f60,0x635de30,
        0x41d38e0,0x41ce910,0x41d4150,0x635de30,0x43bd910,0x41acea0,0x635de30,0x6481ff8,
        0x1681da0,0x141e264,0x635de30,0x635de30,0x63f0a50],'direct and deferred bindings')
    require({r['target'] for r in bindings}==set(ROLES) and len(names)==len(ROLES)-2,'targets')
    for a,b in [(0x41d0a90,0x41cf6c0),(0x41d38e0,0x41ce910)]:
        def element(addr):
            body = bytearray(t.body(addr))
            require(len(body)==357,'element extent')
            ops = operands(t.disassemble(addr,bytes(body)),addr,addr+len(body))
            require(list(ops)==[72,141,185,250,261],'element calls')
            for off,(ins,dest) in ops.items():
                require(ins.mnemonic=='call','element instruction')
                body[off:off+4] = bytes(4)
            return bytes(body),[dest for ins,dest in ops.values()]
        x,dx = element(a)
        y,dy = element(b)
        require(x==y and dx==dy and dx[3]==0x64e4d08,'shared element equivalence')
        direct[hex(a)]['same_fixed_body_as'] = hex(b)
        direct[hex(a)]['calls'] = dx
    inputs = {k:sha((root/k).read_bytes()) for k in ['probe/app/src/main.rs','probe/fu/src/lib.rs',
              'probe/Cargo.lock','probe/Cargo.toml','rmps/src/encode.rs']}
    return code,slots,bindings,info,direct,inputs


def main(first,second):
    t = Target()
    print('RE-009 #3923 node #115',SHA)
    require(first.resolve()!=second.resolve(),'roots')
    result = extract(t,first)
    require(result==extract(t,second),'independent builds')
    for root in (first,second):
        enc = (root/'rmps/src/encode.rs').read_text().splitlines()
        require(enc[526].index('buf.elem_count += 1;')==16,'overflow source')
    vendor = Path('src/node-runtime/vendor/rmp-serde-1.3.0/src/encode.rs')
    require(vendor.read_text().splitlines()[524]==enc[526],'original line')
    code,slots,bindings,info,direct,inputs = result
    native = t.body(VA)
    comparison = compare(code,native,slots)
    require(len(code)==N and comparison['relocation_qualified'],'sequence')
    hits = [a for a,r in t.fdes.items() if r['end']-a==N and
            compare(code,t.body(a),slots)['relocation_qualified']]
    twins = {}
    for a in sorted(hits):
        edges = operands(t.disassemble(a,t.body(a)),a,a+N)
        twins[hex(a)] = [hex(edges[o][1]) for o in (52,466,489,704,730)]
    require(sorted(hits)==[0x21f9730,0x2263f50,VA,0x415d040],'twins')
    require([a for a,edges in twins.items() if edges[:2]==['0x3d50270','0x41d0a90']]==[hex(VA)],
            'array and first element selection')
    print('array and key/value pairs',twins)
    caller = 0x3c13960
    edges = operands(t.disassemble(caller,t.body(caller)),caller,t.fdes[caller]['end'])
    require([(i.address,i.mnemonic) for i,dest in edges.values() if dest==VA]==[(0x3c14b27,'call')],'parent')
    require(t.read(0x7bad2a,13)==b'agent_to_user' and
            (0x3c14afa,0x7bad2a) in [(i.address,x) for i,x in edges.values()],'field')
    print('two builds',sha(code),'native',sha(native))
    print('caller-selected',hex(VA),hex(VA+N),'raw',comparison['raw_equal_bytes'],'fixed',comparison['equal_non_relocation_bytes'])
    print('placed CIE/FDE, raw LSDA',*[len(info[k])//2 for k in ('placed_cie','placed_fde','lsda')])
    for dest,d in direct.items():
        ok = d['comparison'] and d['comparison']['relocation_qualified']
        print(dest,len(d['code'])//2,d['native_length'],ok)
    controls = []
    for variant in ('stride','offset'):
        for root in (first,second):
            paths = sorted((root/variant).glob('app-*.rcgu.o'))
            _,b,rs = find(paths)
            require(len(b)==N,'same-size control')
            cmp = compare(b,native,[r for r,_ in rs])
            require(not cmp['relocation_qualified'] and
                    len(cmp['non_relocation_difference_offsets'])=={'stride':37,'offset':46}[variant],
                    'negative control')
            record = dict(variant=variant,code=b.hex(),slots=[r for r,_ in rs],
                          comparison=cmp,source=sha((root/variant/'main.rs').read_bytes()))
            if root==first:
                controls.append(record)
                print(variant,len(b),len(cmp['non_relocation_difference_offsets']))
            else:
                require(record==controls[-1],'repeat control')
    mask = {r['offset']+j for r in slots for j in range(4)}
    for n in range(N):
        bad = bytearray(native)
        bad[n] ^= 1
        require(compare(code,bad,slots)['relocation_qualified']==(n in mask),'fixed control')
    for r in bindings:
        bad = bytearray(native)
        off = r['offset']
        bad[off] ^= 1
        require(operands(t.disassemble(VA,bytes(bad)),VA,VA+N)[off][1]!=r['address'],'operand')
    for bad in (native[:-1],native+b'\0'):
        try:
            compare(code,bad,slots)
        except ValueError as e:
            require('extent' in str(e),'extent error')
        else:
            raise ValueError('extent control')
    print('rejected',N-len(mask),'fixed flips, 20 operand flips, short and long controls')
    rec = dict(start=VA,end=VA+N,source_offset=0,source_body_sha256=sha(code),target_body_sha256=sha(native),
               target=native.hex(),comparison=comparison,relocations=slots,bindings=bindings,
               frame=t.fdes[VA],unwind_and_location=info)
    doc = dict(node115=SHA,records=[rec],twins=twins,inputs=inputs,helpers=direct,controls=controls)
    for name,blob in [('census.json',(json.dumps(doc,indent=2)+'\n').encode()),('bodies.bin',code)]:
        if sys.argv[3:]==['--save']:
            (HERE/name).write_bytes(blob)
        require((HERE/name).read_bytes()==blob,name)


if __name__=='__main__':
    main(Path(sys.argv[1]),Path(sys.argv[2]))
