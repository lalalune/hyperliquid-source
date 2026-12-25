"""Disjoint references, typed tables and literal selection for the open path."""
import struct

from compiler import check
from locate import only, nearest

FMT_ERROR = b'a Display implementation returned an error unexpectedly'
UNWRAP = b'called `Result::unwrap()` on an `Err` value'
MISSING = b'no entry found for key'


def items(img, code, slots):
    out={}

    def bind(key, address, basis, **evidence):
        out[key]=img.record('data.'+key,address,basis,**evidence)
        return address

    def literal(role, value, *, edge=None, near=None):
        if edge:
            a=img.edge(*edge)
            origin=f'disjoint RIP operand at {edge[1]:#x}'
        else:
            hits=list(img.find(value))
            if near:
                a=nearest(hits,near)
                origin=f'closest occurrence to {near:#x} of {len(hits)}'
            else:
                a=only(hits,role)
                origin='unique literal'
        check(img.in_section(a,'.rodata') and img.read(a,len(value))==value,role)
        return bind(role,a,origin,bytes=value.hex())

    def location(role,suffix,line,column,*,edge=None,near=None):
        suffix=suffix.encode()
        match=struct.pack('<II',line,column)
        hits=[]
        for a,file_va in img.dynamic.items():
            if a&7 or not img.in_section(a,'.data.rel.ro') or not img.in_section(file_va,'.rodata'):
                continue
            if img.read(a+16,8)!=match:
                continue
            n=struct.unpack('<Q',img.read(a+8,8))[0]
            if len(suffix)<=n<256 and img.read(file_va,n).endswith(suffix):
                hits.append(a)
        if edge:
            a=img.edge(*edge)
            origin=f'disjoint location reference at {edge[1]:#x}'
        elif near:
            a=nearest(hits,near)
            origin=f'closest Location to {near:#x}'
        else:
            a=only(hits,role)
            origin='unique Location'
        check(a in hits and img.read(a,8)==bytes(8),role)
        return bind(role,a,origin,path_suffix=suffix.decode(),line=line,column=column,
                    candidates=len(hits),file=hex(img.dynamic[a]),bytes=img.read(a,24).hex())

    def table(role,va,size,alignment,functions,origin):
        check(img.in_section(va,'.data.rel.ro'),role)
        raw=img.read(va,8*(2+len(functions)))
        check(raw==struct.pack('<QQQ',0,size,alignment)+bytes(len(raw)-24),role)
        resolved=[]
        for j,expect in enumerate(functions):
            addr=va+(0 if not j else (2+j)*8)
            if expect is None:
                check(addr not in img.dynamic,role+' null drop')
                continue
            dest=img.dynamic[addr]
            actual=img.frames[dest]['end']-dest
            if isinstance(expect,str):
                check(dest==code[expect],(role,expect))
            else:
                check(actual==expect,(role,expect,actual))
            resolved.append([addr-va,hex(dest),actual,expect])
        return bind(role,va,origin,bytes=raw.hex(),members=resolved)

    guard=code['core_guard']
    literal('empty_fmt',b'\xc0\0',edge=(guard,guard+0x9c))
    literal('config_fmt',b'\xc0\x18/hyperliquid_data/db_hub\0',edge=(guard,guard+0x61))
    literal('slash_fmt',b'\xc0\x01/\xc0\0',edge=(0x38c40f0,0x38c4195))
    literal('remove_name',b'remove_dir',edge=(0x1698c00,0x1698c50))
    literal('owner_template',b'\x17OwnedDbDir invalid dir \xc0\0')
    literal('first_byte',b'c'*16)
    literal('last_byte',b't'*16)
    both=only(img.find(b'checkpointOwnedDbDir'),'constructor literals')
    bind('checkpoint',both,'unique adjacent pattern and namespace',bytes=b'checkpoint'.hex())
    bind('namespace',both+10,'follows pattern',bytes=b'OwnedDbDir'.hex())
    location('owner_panic','db/src/owned_db_home.rs',21,9)
    literal('blocks_error',b'Could not create RocksDB block based options')
    literal('options_error',b'Could not create RocksDB options')
    for label,line,col in (('options',3065,13),('cache',56,86),('blocks',650,9)):
        location(label+'_location','rocksdb/src/db_options.rs',line,col)
    # The non-inlined raw-open caller and the shard routers independently
    # use these same error paths and literals.
    literal('path_error',b'#Failed to convert path to CString: \xc0\0',
            edge=(0x5828160,0x58282ba))
    literal('mkdir_error',b'%Failed to create RocksDB directory: `\xc0\x02`.\0',
            edge=(0x5828160,0x5828375))
    literal('null_handle',b'Could not initialize database.',edge=(0x5828160,0x582850a))
    literal('evm_missing',MISSING,edge=(0x3d4c7c0,0x3d4cb58))

    base=code['is_dir']
    mode=img.edge(base,base+0xd0)
    check(img.in_section(mode,'.data') and
          img.edge(base,base+0xab)==img.edge(base,base+0xe4)==mode+24 and
          img.read(mode+24,4)==struct.pack('<I',3),'shared build-mode state')
    init=img.dynamic[mode]
    check(img.frames[init]['end']-init==2364,'build mode initializer extent')
    bind('mode',mode,'metadata is_dir cell and both +24 state references',
         initializer=hex(init),state_word=3)
    for prefix,address,tab,source,method,n in [
        ('mode',base,base+0xeb,base+0xf2,'build_force',78),
        ('config',guard,guard+0x273,guard+0x27a,'config_force',102),
    ]:
        v=table(prefix+'_force_table',img.edge(address,tab),8,8,
                [None,method,n],f'disjoint force at {tab:#x}')
        loc=location(prefix+'_once','std/src/sync/once.rs',219,20,edge=(address,source))
        check(loc==v+40,'Once location follows its vtable')

    # Each independent caller pairs a String writer with an unwrap-failure
    # message, Debug trait object and alloc::string::String source Location.
    for name,start,w,f,e,t in (
        ('evm',0x37c20f0,0x37c23b6,0x37c24d6,0x37c24dd,0x37c24e4),
        ('core',0x4e4c690,0x4e4c6e8,0x4e4c825,0x4e4c82c,0x4e4c833),
        ('dirs',0x57e8870,0x57e88ce,0x57e8917,0x57e891e,0x57e8925),
    ):
        writer=table(name+'_writer_table',img.edge(start,w),24,8,
                     [21,name+'_writer',270,19],f'fmt::Write at {w:#x}')
        literal(name+'_fmt_error',FMT_ERROR,edge=(start,f))
        table(name+'_fmt_table',img.edge(start,e),0,1,[None,25],f'fmt::Error at {e:#x}')
        loc=location(name+'_fmt_location','alloc/src/string.rs',2916,14,edge=(start,t))
        check(loc==writer+48,'String location after writer')
    for name,start,msg,tab in (
        ('evm',0x3915d30,0x3915f4e,0x3915f55),
        ('core',0x4e4a960,0x4e4abcd,0x4e4abd4),
    ):
        literal(name+'_unwrap',UNWRAP,edge=(start,msg))
        table(name+'_anyhow',img.edge(start,tab),8,8,[8,'anyhow_debug'],
              f'anyhow::Error at {tab:#x}')
        location(name+'_hub_location','db/src/db_hub.rs',25,38,near=out[name+'_writer_table'])

    # The Error::fmt methods themselves identify their own string pool.
    # Keep the two mono copies separate even though their fixed bytes agree.
    for name in ('evm','core'):
        debug=code[name+'_error_debug']
        destroy=code[name+'_error_destroy']
        label=img.edge(debug,debug+0x17)
        check(img.read(label,5)==b'Error','Debug type label')
        message=img.edge(debug,debug+0x34)
        check(img.read(message,7)==b'message','Debug field label')
        literal(name+'_open_unwrap',UNWRAP,near=message)
        t=only((a for a,v in img.dynamic.items() if v==destroy and img.dynamic.get(a+24)==debug),
               name+' RocksDB error')
        table(name+'_error_table',t,24,8,[name+'_error_destroy',name+'_error_debug'],
              'unique RocksDB error drop and Debug pair')
        location(name+'_open_location','db/src/rocks_db.rs',58,49,near=t)
        near=out['evm_hub_location'] if name=='evm' else out['core_open_location']
        location(name+'_missing_location','db/src/owned_db_home.rs',72,37,near=near)
    literal('core_missing',MISSING,near=out['dirs_fmt_error'])
    check(out['core_open_location']==out['core_missing_location']+24 and
          out['evm_hub_location']==out['evm_missing_location']+24,'paired panic records')
    return out
