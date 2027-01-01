"""RE-006 #3915. Rebuild the journal loop and trace the tag-8 cleanup routes."""
from verify import (ROOT, HERE, NODE, CASES, ELFFile, check, decode, digest, eh_frame_records,
                    io, json, subprocess, tempfile, reject)
import argparse
import struct
from fde_extents import uleb


def sources(spot):
    def read(path, expected):
        raw = (ROOT/'research/work-items'/('RE-006-i3915-'+path)).read_bytes()
        check(digest(raw) == expected, path)
        return raw.decode()

    allocator = read('user-snapshot-sweeps/sweep.rs',
                     'f8115e652601e5f73e625cd4ba6ab9f479936673d5aa6490ad3b1bf16cc20773')
    types = read('book-event-release/record.rs',
                 '9b4cc80b98d760be87f0255c7a8ac2e85c5fc0a7e86ca162906d2787872d469b')
    tags = read('journal-tags/journal.rs',
                '632cc9755d794f7762ebfd169c626fad78f096ef0ef2dea5eb7fdd6fa25287a6')
    prefix = types.split('extern crate base;')[1].split('#[repr(C)]\nstruct Side(')[0]
    if spot:
        prefix = prefix.replace('const DELTA: usize = 8;', 'const DELTA: usize = 0;')
    return (allocator.split('mod l1_map;')[0] + prefix + (HERE/'side.rs').read_text()
            + tags.split('#[cfg(test)]')[0] + (HERE/'flow.rs').read_text())


def frame(obj,sec,syms):
    eh = obj.get_section_by_name('.eh_frame').data()
    refs = {}
    for r in obj.get_section_by_name('.rela.eh_frame').iter_relocations():
        sym = syms.get_symbol(r['r_info_sym'])
        refs[r['r_offset']] = (sym.name or obj.get_section(sym['st_shndx']).name,
                               r['r_info_type'],r['r_addend'])
    pc, = [p for p,entry in refs.items() if entry==(sec.name,2,0)]
    start = pc-8
    length,delta,zero,width,aug = struct.unpack_from('<IIIIB',eh,start)
    check(zero==0 and width==sec.data_size and aug in [0,4],'frame size')
    base = start+4-delta
    n, = struct.unpack_from('<I',eh,base)
    cie = eh[base:base+4+n]
    fde = eh[start:start+4+length]
    lsda = b''
    if aug:
        name = '.gcc_except_table.'+sec.name[6:]
        check(refs[start+17]==(name,2,0),'LSDA ref')
        symbol,kind,addend = refs[base+19]
        check(symbol.endswith('DW.ref.rust_eh_personality') and (kind,addend)==(2,0),'personality')
        lsda = obj.get_section_by_name(name).data()
    return cie,fde,lsda


def check_frame(parts,row,read):
    cie,fde,lsda = parts
    ca,fa,va,la = (row[key] for key in ['cie','fde','start','lsda'])
    cc,ff = bytearray(cie),bytearray(fde)
    struct.pack_into('<Ii',ff,4,fa+4-ca,va-(fa+8))
    check(bool(lsda)==(la is not None),'LSDA presence')
    if lsda:
        struct.pack_into('<i',cc,19,0x64efa28-(ca+19))
        struct.pack_into('<i',ff,17,la-(fa+17))
    for address,placed in [(ca,cc),(fa,ff)]:
        length, = struct.unpack('<I',read(address,4))
        check(length+4==len(placed) and read(address,len(placed))==placed,
              (hex(va),hex(address),'frame mismatch'))
    if lsda:
        check(read(la,len(lsda))==lsda,'helper LSDA')
    return cc,ff


def unwind(parts,row,read):
    cie,fde,lsda = parts
    cc,ff = check_frame(parts,row,read)
    for key in ('start','cie','fde','lsda'):
        if row[key] is None:
            continue
        broken = dict(row)
        broken[key] += 4
        reject(check_frame,parts,broken,read)
    print('CIE',len(cc),'FDE',len(ff),'LSDA',len(lsda),'placed')
    return dict(row=row,cie=cie.hex(),fde=fde.hex(),lsda=lsda.hex(),
                placed_cie=cc.hex(),placed_fde=ff.hex())


def build(spot, optional):
    with tempfile.TemporaryDirectory(dir=ROOT/'work') as tmp:
        from pathlib import Path
        d = Path(tmp)
        code = sources(spot)
        (d/'batch.rs').write_text(code)
        (d/'test.rs').write_text(code+(HERE/'paths.rs').read_text())
        cmd = ['rustc','+1.95.0','--edition=2024','--cfg','spot' if spot else 'perp']
        if optional:
            cmd.extend(['--cfg','optional'])
        subprocess.run(cmd+['--test','test.rs','-o','tests'],cwd=d,check=True)
        check(b'1 passed; 0 failed' in subprocess.check_output(
            ['./tests','--test-threads=1'],cwd=d), 'path tests')
        subprocess.run(cmd+['-Copt-level=3','-Coverflow-checks=yes','-Crelocation-model=pie',
                            '--crate-type=rlib','--emit=obj','-Ccodegen-units=1','batch.rs'],
                       cwd=d,check=True)
        obj = ELFFile(io.BytesIO((d/'batch.o').read_bytes()))
        syms = obj.get_section_by_name('.symtab')
        out = {}
        for key, marker in [('low','low'),('high','high'),('fill','$LT$batch..Inline$GT$'),
                            ('guard','array..Guard'),('iterator','IntoIter$LT$batch..Incoming')]:
            s, = [s for s in syms.iter_symbols() if s['st_info']['type']=='STT_FUNC'
                  and (s.name==marker if key in ('low','high') else marker in s.name)]
            sec = obj.get_section(s['st_shndx'])
            check(s['st_value']==0 and s['st_size']==sec.data_size, key)
            rels = obj.get_section_by_name('.rela'+sec.name)
            check(rels['sh_info']==s['st_shndx'], key)
            rows = []
            for r in rels.iter_relocations():
                t = syms.get_symbol(r['r_info_sym'])
                label = t.name or obj.get_section(t['st_shndx']).name
                rows.append([r['r_offset'],r['r_info_type'],r['r_addend'],label])
            tab = obj.get_section_by_name('.gcc_except_table.'+key)
            out[key] = sec.data(),rows,tab.data() if tab else None
            if key in ('iterator','fill'):
                out[key+'_frame'] = frame(obj,sec,syms)
        return out


def sites(data):
    check(data[:2]==b'\xff\x9b','LSDA header')
    n,i = uleb(data,2,len(data))
    end = i+n
    check(end<=len(data) and data[i]==1,'ULEB128 entries')
    length,i = uleb(data,i+1,end)
    stop = i+length
    check(stop<=end,'table overflow')
    rows = []
    while i<stop:
        entry = []
        for _ in range(4):
            v,i = uleb(data,i,stop)
            entry.append(v)
        rows.append(entry)
    return data[:end].hex(),rows


def route(ins,rows,pc,dest):
    check(ins[pc].mnemonic=='call',hex(pc))
    matches = [(p,a) for x,n,p,a in rows if x<=pc and pc+ins[pc].size<=x+n]
    check(matches==[(dest,0)] and dest in ins, (hex(pc),matches))


def compare(a, original, rebuilt, offset, helper=False):
    raw,rel,lsda = rebuilt
    common = list(zip(original,raw))
    diff = [i for i,(x,y) in enumerate(common) if x!=y]
    item = dict(va=hex(a),target_size=len(original),target_hash=digest(original),
                offset=offset,size=len(raw),sha256=digest(raw),rela=rel,
                raw_equal=len(common)-len(diff),unequal_common_offsets=diff)
    print(hex(a),len(raw),'vs',len(original),'raw',len(common)-len(diff),'RELA',len(rel))
    if helper and len(original)==len(raw):
        fields = set()
        for p,k,b,label in rel:
            check(k in (4,9) and b==-4 and 0<=p<=len(raw)-4 and not fields.intersection(range(p,p+4)),label)
            fields.update(range(p,p+4))
        check(set(diff)<=fields,'helper difference')
        item['non_field_differences'] = 0
        # Resolve only actual object relocation fields using observed node addresses.
        placed = bytearray(raw)
        bound = []
        for p,k,b,label in rel:
            if label == '_rjem_sdallocx':
                target = 0x64df4a0
            elif 'batch..Incoming' in label:
                target = {0x594c310:0x5947550,0x594d4d0:0x5948db0}[a]
            elif label == '_Unwind_Resume':
                target = 0x63f0a50
            else:
                check('panic_in_cleanup' in label,label)
                target = 0x64df4c0
            check(k==(9 if target in (0x64df4a0,0x64df4c0) else 4),label)
            struct.pack_into('<i',placed,p,target+b-(a+p))
            bound.append(hex(target))
        check(placed==original,'helper placement')
        item['target_assisted_destinations'] = bound
        item['placed_hash'] = digest(placed)
        for i,(p,_,b,_) in enumerate(rel):
            broken = bytearray(placed)
            struct.pack_into('<i',broken,p,int(bound[i],16)+4+b-(a+p))
            reject(check,broken==original,'shifted binding')
        print('placed',len(placed),'bytes',len(rel),'target-assisted fields')
    return item


def follow(a, original, built, spot, native_table, helpers, calls, optional):
    raw,rel,tab = built
    # In the object duplicate is loaded into a register at one of its two calls.
    if spot:
        src = [0x328,0x359,0x3a9,0x418,0x4c6,0x584,0x59a,0x67a]
        ref = [0x5b6,0x5e8,0x669,0x6de,0x7f3,0x8a6,0x8c5,0xad4]
        obj_pad = [0x6f6,0x6f6,0x6dc,0x6dc,0x6c5,0x6f6,0x6f6,0x70d]
        tgt_pad = [0xb6d,0xb6d,0xb52,0xb52,0xb30,0xb6d,0xb6d,0xb8a]
        pads = [0xb43,0xb60,0xb80,0xb19,0xc11]
        local = [0x6d5,0x6ef,0x706,0x6ae,0x71a]
        load,reg = 0x409,'r14'
    else:
        src = [0x495,0x50c,0x5df,0x698,0x6b7,0x383]
        ref = [0x50d,0x58d,0x6c0,0x771,0x789,0x38c]
        obj_pad = [0x860,0x860,0x849,0x87a,0x87a,0x8b6]
        tgt_pad = [0x976,0x976,0x957,0x991,0x991,0x9b6]
        pads = [0x967,0x984,0x9a1,0x8d8,0xac7]
        local = [0x859,0x873,0x88a,0x802,0x982]
        load,reg = 0x48e,'rax'
    slots = [0x3b0,0xa08,0x658] if spot else [0xd8,0xed8,0x900]
    if optional:
        if spot:
            src = [0x305,0x331,0x3c0,0x42d,0x531,0x5ec,0x5fd,0x6f2]
            obj_pad = [0x76e,0x76e,0x754,0x754,0x73d,0x76e,0x76e,0x785]
            local = [0x74d,0x767,0x77e,0x726,0x792]
            load,reg = 0x3b1,'rax'
            slots = [0x130,0x130,0x6a0]
        else:
            src = [0x4a9,0x523,0x645,0x6fe,0x716,0x37c]
            obj_pad = [0x8d0,0x8d0,0x8b9,0x8ea,0x8ea,0x927]
            local = [0x8c9,0x8e3,0x8fa,0x870,0x9f5]
            load,reg = 0x4a2,'rax'
            slots = [0xf0,0xf0,0x918]
    dst, obj = decode(original,a),decode(raw,0)
    tbytes,tr = sites(native_table)
    obytes,ob = sites(tab)
    labels = {p:label for p,kind,add,label in rel if add==-4 and kind in (4,9)}
    roles = (['status','adjust'] if spot else [])+['duplicate','duplicate','update','query','finish','accept']
    checks = 0
    routes = []
    for name,t,o,tp,op in zip(roles,ref,src,tgt_pad,obj_pad,strict=True):
        for ins,rows,site,pad in [(dst,tr,t,tp),(obj,ob,o,op)]:
            route(ins,rows,site,pad)
            corrupt = [[x,n,p+1 if x<=site<x+n else p,action] for x,n,p,action in rows]
            reject(route,ins,corrupt,site,pad)
            checks+=1
        if obj[o].op_str==reg:
            check(obj[load].mnemonic=='mov' and obj[load].op_str.startswith(reg+', ')
                  and labels[load+obj[load].disp_offset]==name=='duplicate','indirect clone')
        else:
            check(labels[o+obj[o].disp_offset]==name,name)
        if name in ('duplicate','accept'):
            want = (0x50a8b10 if spot else 0x50a8630) if name=='duplicate' else calls['sink']
            check(dst[t].op_str==hex(want),name)
        else:
            slot,_ = calls[hex(t)]
            check(dst[t].address+dst[t].size+dst[t].disp==int(slot,16),name)
        routes.append([name,hex(t),hex(tp),hex(o),hex(op)])
    for key,t,o in zip(['fill','guard','fill','iterator','iterator'],pads,local,strict=True):
        marker = {'fill':'batch..Inline','guard':'array..Guard','iterator':'IntoIter$LT$batch..Incoming'}[key]
        check(dst[t].mnemonic==obj[o].mnemonic=='call' and dst[t].op_str==hex(helpers[key])
              and marker in labels[o+1],(key,t,o))
    # Check both exceptional branches through the first release of the working fill.
    paths = {}
    for source,ins,base,pcs,landing,slots in [
            ('node',dst,a,pads,tgt_pad,[0x260,0x260,0xb78] if spot else [0xf0,0xf0,0x918]),
            ('rust',obj,0,local,obj_pad,slots)]:
        paths[source] = []
        for pad,expected in [(landing[-6],[1,2]),(landing[-4],[0,2]),(landing[-3],[2])]:
            pc = pad
            seen = []
            arg = None
            trail = []
            for _ in range(20):
                i = ins[pc]
                trail.append([hex(pc),i.bytes.hex()])
                if i.mnemonic=='lea' and i.op_str.startswith('rdi, [rsp + '):
                    arg = i.disp
                if i.mnemonic=='call':
                    j = pcs.index(pc)
                    check(j<3 and slots[j]==arg,'wrong cleanup argument')
                    seen.append(j)
                    if j==2:
                        break
                check(i.mnemonic in ('lea','mov','jmp','call'),'unexpected transfer')
                pc = i.operands[0].imm-base if i.mnemonic=='jmp' else pc+i.size
            check(seen==expected,'wrong release order')
            paths[source].append(trail)
    return dict(cleanup_paths=paths,routes=routes,native_lsda=tbytes,object_lsda=obytes,negative_controls=checks,
                helper_sites=[pads,local])


def marker_path(ins,base,coords,spot):
    # Check the saved head, both length settings and convergence, allowing
    # register-only differences between the layouts.
    test,zero,load,cmp,branch,restore,arg,join,reg,stack = coords
    first = f'qword ptr [rsp + {stack:#x}]'
    check(ins[test].mnemonic=='test' and ins[test].op_str in ('rcx, rcx','r15, r15'),'test')
    check(ins[load].mnemonic=='mov' and ins[load].op_str==reg+', '+first,'first participant')
    check(ins[cmp].mnemonic=='cmp' and ins[cmp].op_str==reg+', 2','marker')
    check(ins[restore].mnemonic=='mov' and ins[restore].op_str==first+', '+reg,'restore')
    check(ins[arg].mnemonic=='lea' and ins[arg].op_str==f'rsi, [rsp + {stack:#x}]','update pair')
    pcs = [test,zero,load,cmp,branch,restore,arg]
    for start,end in [(test,zero),(cmp,branch)]:
        check(ins[end].mnemonic=='je' and ins[end].operands[0].imm==base+join,'bypass')
        check(all(i.mnemonic in ('mov','lea') for p,i in ins.items() if start<p<end),'flags')
    width = 584 if spot else 568
    for start,end in [(load,cmp),(branch,arg)]:
        region = [p for p in ins if start<p<end]
        sizes = [p for p in region if ins[p].mnemonic=='mov' and ins[p].op_str==f'edx, {width:#x}']
        copies = [p for p in region if ins[p].mnemonic=='call']
        check(len(sizes)==len(copies)==1 and sizes[0]<copies[0],'pair minus first word')
        pcs.extend(sizes+copies)
    return [[hex(p),ins[p].bytes.hex()] for p in sorted(pcs)]


def markers(va,original,raw,spot):
    if spot:
        target = (0x5f6,0x601,0x72f,0x74a,0x757,0x75d,0x7e4,0x891,'r14',0x260)
        source = (0x378,0x37b,0x47c,0x496,0x4ac,0x4ff,0x521,0x5cf,'r13',0x130)
    else:
        target = (0x49d,0x4a0,0x5f0,0x60a,0x616,0x61c,0x6af,0x75e,'r14',0xf0)
        source = (0x45a,0x45d,0x58f,0x5ae,0x5b2,0x60d,0x632,0x6e3,'rbp',0xf0)
    result = {}
    for name,body,base,coords in [('node',original,va,target),('object',raw,0,source)]:
        ins = decode(body,base)
        result[name] = marker_path(ins,base,coords,spot)
        for j in (1,2,3,4,5,6):
            pc = coords[j]
            altered = bytearray(body)
            altered[pc+ins[pc].size-1] ^= 1
            reject(marker_path,decode(bytes(altered),base),base,coords,spot)
    print('optional aggregate, both bypasses to query, 12 controls')
    return result


def main():
    args = argparse.ArgumentParser()
    args.add_argument('--write',action='store_true')
    args.add_argument('--optional',action='store_true')
    opts = args.parse_args()
    write,optional = opts.write,opts.optional
    stem = 'optional' if optional else 'joined'
    node = (ROOT/'artifacts/node/115/hl-node').read_bytes()
    check(digest(node)==NODE,'node')
    print('RE-006-i3915-flush-update',NODE)
    image = ELFFile(io.BytesIO(node))
    fdes = {r['start']:r for r in eh_frame_records(node)[1]}
    def read(a,n):
        p, = image.address_offsets(a,n)
        return node[p:p+n]
    def body(a):
        return read(a,fdes[a]['end']-a)
    out = {}
    blob = bytearray()
    stage = json.loads((HERE/'records.json').read_text())
    for spot,helpers in [(False,dict(fill=0x5945b10,guard=0x5b10200,iterator=0x594c310)),
                         (True,dict(fill=0x5947070,guard=0x5b12af0,iterator=0x594d4d0))]:
        obj = build(spot,optional)
        check(obj==build(spot,optional),'two builds')
        print('spot' if spot else 'perp','two builds',18 if spot else 14,'paths each')
        for key,a in helpers.items():
            out[hex(a)] = compare(a,body(a),obj[key],len(blob),True)
            if key+'_frame' in obj:
                out[hex(a)]['unwind'] = unwind(obj[key+'_frame'],fdes[a],read)
            blob.extend(obj[key][0])
        for name,a,*_ in CASES:
            if name.startswith('spot')!=spot:
                continue
            key = name.split('_')[1]
            rec = stage['comparisons'][name]
            original = body(a)
            check(digest(original)==rec['target_hash'],'target')
            item = compare(a,original,obj[key],len(blob))
            blob.extend(obj[key][0])
            sink = dict(perp_low=0x5b65890,perp_high=0x51f9c70,spot_high=0x51fa7a0,spot_low=0x5b65c60)
            item.update(follow(a,original,obj[key],spot,read(fdes[a]['lsda'],180),helpers,
                               dict(rec['calls'],sink=sink[name]),optional))
            print(len(item['routes']),'protected calls',item['negative_controls'],'controls')
            if optional:
                item['marker_sites'] = markers(a,original,obj[key][0],spot)
            out[hex(a)]=item
    for path,data in [(HERE/(stem+'.bin'),blob),(HERE/(stem+'.json'),(json.dumps(
            dict(node=NODE,entries=out),separators=(',',':'), sort_keys=True)+'\n').encode())]:
        if write:
            path.write_bytes(data)
        check(path.read_bytes()==data,str(path))


if __name__=='__main__':
    main()
