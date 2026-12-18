"""RE-010 #3920. Follow the actual cap update relocations in the split lookup build."""
import json
import tree as t


def follow(node, frames, relative, funcs, apply):
    prior = json.loads((t.HERE/'tree.json').read_text())
    imports = {}
    dyn = node.get_section_by_name('.dynsym')
    for r in node.get_section_by_name('.rela.dyn').iter_relocations():
        if r['r_info_type'] == 6 and r['r_addend'] == 0:
            imports[r['r_offset']] = dyn.get_symbol(r['r_info_sym']).name
    results, failures, data = {}, {}, {}
    for i, base in enumerate(prior['groups']):
        pending, seen = [], set()
        for pos, tag in ((0x106,'6remove'),(0x176,'4step'),(0x202,'6insert'),(0x2c7,'10dying_next')):
            _,kind,add,name,_ = apply[pos]
            t.require((kind,add)==(4,-4) and tag in name,'cap call')
            pending.append((name.removeprefix('.text.'), t.PINS[pos][i+2]))
        while pending:
            name, va = pending.pop()
            if (name,va) in seen:
                continue
            seen.add((name,va))
            (obj, sec), = funcs[name]
            src = sec.data()
            refs = t.relas(obj,sec)
            key = hex(va)
            frame = frames[va]
            target = t.read(node,va,frame['end']-va,'.text')
            fields = [dict(offset=o,width=4,kind=k,addend=a,symbol=s)
                      for o,k,a,s,_ in refs]
            match = t.bp.compare(src,target,fields) if len(src)==len(target) else None
            row = dict(symbol=name,frame=frame,source=t.digest(src),source_length=len(src),
                       target=t.digest(target),fields=fields)
            if not match or not match['relocation_qualified']:
                failures[key] = row
                print('map gap',key,len(src),len(target))
                continue
            if key in results:
                t.require(not refs and src==target and 'binary_search_by' in name,'duplicate')
                results[key]['alias'] = name
                continue
            print('map',key,len(src),match['raw_equal_bytes'],len(refs))
            placed = bytearray(src)
            for f,(off,k,a,s,ref) in zip(fields,refs,strict=True):
                dst = t.destination(target,va,off)
                t.require(src[off:off+4]==bytes(4) and a==-4,'field')
                f['destination'] = dst
                if k==4:
                    if s=='_Unwind_Resume':
                        t.require(dst==0x63f0a50,'resume')
                    else:
                        pending.append((s.removeprefix('.text.'),dst))
                elif k==9:
                    addr,goal = base['got'][s]
                    t.require(hex(dst)==addr and
                              (hex(relative[dst]) if dst in relative else imports[dst])==goal,'GOT')
                    f['referent'] = goal
                else:
                    t.require(k==2,'relocation kind')
                    unit = obj
                    if ref is None:
                        (unit,ref), = [(owner,owner.get_section(sym['st_shndx']))
                                       for owner in {x for defs in funcs.values() for x,_ in defs}
                                       for sym in owner.get_section_by_name('.symtab').iter_symbols()
                                       if sym.name==s and isinstance(sym['st_shndx'],int)]
                    item = t.literal(unit,ref,node,dst,relative)
                    t.require(data.setdefault(hex(dst),item)==item==base['constants'][hex(dst)],'data')
                t.struct.pack_into('<i',placed,off,dst+a-va-off)
            observed = [[f['offset'],f['kind'],hex(f['destination'])] for f in fields]
            t.require(observed==base['matches'][key]['edges'],'cap-tree field destinations')
            t.require(placed==target and row['source']==base['matches'][key]['source'],'placement')
            t.require(not t.bp.compare(src,bytes([target[0]^1])+target[1:],fields)['relocation_qualified'],
                      'opcode mutation')
            for j,f in enumerate(fields):
                bad = bytearray(target)
                bad[f['offset']] ^= 1
                t.require(bad!=placed and t.bp.compare(src,bad,fields)['relocation_qualified'],'redirect')
                t.require(not t.bp.compare(src,target,fields[:j]+fields[j+1:])['relocation_qualified'],'omit')
            results[key] = dict(**row,body=src.hex(),raw_equal=match['raw_equal_bytes'],
                                unwind=t.unwind(node,frame,name,obj,sec))
    return dict(operations=results,unmatched=failures,map_data=data)
