"""RE-012. Pin the NV record path, whole FUNC/FDE comparisons and remaining differences."""
import argparse
import importlib.util
import json
from pathlib import Path
import struct
import subprocess

HERE = Path(__file__).resolve().parent
WORK = HERE.parent
spec = importlib.util.spec_from_file_location('cli', WORK/'RE-012-node115-cli-result-boundaries/verify.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)
require, read, digest = cli.require, cli.read, cli.digest
PRIOR = WORK/'RE-012-node115-gossip-nv-mempool/records.json'

RECORD, HASH, ACTIONS, ITEM = 0x5a80250, 0x5073b20, 0x5091960, 0x5923350
SIGNATURE, NUMBER, V, VAULT = 0x53d6fd0, 0x508a4f0, 0x50768e0, 0x5072c50
RAW, UINT, EXPIRY, DECIMAL = 0x4e1c250, 0x4e1c600, 0x50796a0, 0x595a3b0
ESC, RES, PANIC, ERR = 0x50a3510, 0x5963a10, 0x64df730, 0x64e0b08
SLOTS = {0x64df570:0x16817e0, 0x64e4d08:0x2eabb50, PANIC:0x1680e60,
         ERR:0x5c54800, 0x64df848:0x1681e40, 0x64df520:0x1681da0}
EDGES = {
    0x5a88864:0x4e3eaa0, 0x4e3ec13:0x50e6760, 0x50e67fc:RECORD,
    0x5a8029c:HASH, 0x5a802c1:ACTIONS, 0x5073bf9:RAW, 0x5091a3b:ITEM, 0x5091a86:ITEM,
    0x592339f:0x5077ea0, 0x5077f5a:SIGNATURE, 0x59233db:VAULT, 0x5072d25:RAW,
    0x5923405:0x50979c0, 0x5923437:0x5079cc0, 0x5923464:0x5079ee0, 0x5923480:0x59d7540,
    0x59d7554:EXPIRY, 0x5079758:DECIMAL, 0x53d701b:NUMBER, 0x53d7045:NUMBER,
    0x53d706e:V, 0x508a5fa:UINT,
}
TEXT = {
    0x92469b:b'r', 0x92466c:b's', 0x9247d2:b'v', 0x93b509:b'tx_hash', 0x93b86f:b'signed_actions',
    0x91c251:b'internal error: entered unreachable code', 0x918566:b'0x0', 0x918564:b'0x',
    0x9382e7:''.join(f'{i:02d}' for i in range(100)).encode(),
}
LOC = {0x64a1ea0:('serde_json/src/ser.rs',641,42), 0x649cfc8:('impl-serde/src/serialize.rs',170,20),
       0x64b67e8:('itoa/src/lib.rs',224,1)}
ENTRY = 'SerializeMap15serialize_entry'
WRITE = 'u64$GT$5write'
TOKEN = {
    HASH:ENTRY, ACTIONS:ENTRY, NUMBER:ENTRY, V:ENTRY, RAW:'13serialize_raw',
    UINT:'14serialize_uint', ITEM:'fields..Action', DECIMAL:WRITE,
    ESC:'27format_escaped_str_contents', RES:'21do_reserve_and_handle', PANIC:'panicking5panic',
    ERR:'Error6syntax', 0x64df570:'slice_index_fail', 0x64e4d08:'10to_hex_raw',
    0x64df848:'panic_const_sub_overflow', 0x64df520:'panic_const_add_overflow',
}
# All source relocations in offset order. Offset, kind and addend are checked
# against the complete object section and the linked operand independently.
COLD = [0x91c251,0x64a1ea0,PANIC]
TARGETS = {
    SIGNATURE:[0x92469b,NUMBER,0x92466c,NUMBER,0x9247d2,V,ERR,RES,RES],
    HASH:[ESC,RAW,*COLD,*[RES]*4], VAULT:[ESC,RAW,*COLD,*[RES]*5],
    NUMBER:[ESC,UINT,*COLD,*[RES]*4], ACTIONS:[ESC,ITEM,ITEM,RES,*COLD,*[RES]*6],
    UINT:[0x918566,ESC,0x64e4d08,ESC,RES,0x649cfc8,0x64df570,RES,RES],
    DECIMAL:[0x9382e7]*3+[0x64b67e8,0x64df848,0x64b67e8,0x64df520],
    RECORD:[0x93b509,HASH,0x93b86f,ACTIONS,ERR,RES,RES],
    RAW:[0x64e4d08,ESC,0x918564,ESC,RES,RES,RES],
}


def body(im, va):
    start, end = im.exact_fde(va)
    return read(im, start, end-start)


def context(im, rel):
    prior = digest(PRIOR.read_bytes())
    require(prior == 'bc8981cbee5a75a8c7c6a52e86e8f3b013a21595e37e1b1f658ea1557d734b51', 'consumer')
    edges, funcs = {}, set(SLOTS.values()) | {ESC,RES}
    for pc,dest in EDGES.items():
        fragment = read(im,pc,5)
        opcode = 0xe9 if pc in (0x5077f5a,0x59d7554) else 0xe8
        require(fragment[0]==opcode and cli.rel32(fragment,pc,1)==dest, f'edge {pc:#x}')
        edges[hex(pc)] = [fragment.hex(),hex(dest)]
        funcs.update([im.fde(pc)[0],dest])
    for slot,va in SLOTS.items():
        require(rel[slot]==va, f'GOT {slot:#x}')
    fdes = {}
    for va in sorted(funcs):
        data = body(im,va)
        fdes[hex(va)] = dict(end=hex(va+len(data)),sha256=digest(data))
    return dict(consumer_sha256=prior, edges=edges, fdes=fdes,
                got={hex(k):hex(v) for k,v in SLOTS.items()})


def check_data(im,rel,obj,section,dest):
    raw = obj.data[section]
    require(raw == read(im,dest,len(raw)), f'linked section {dest:#x}')
    if dest in TEXT:
        require(raw==TEXT[dest] and not obj.refs(section), 'literal')
        return dict(raw=raw.hex())
    suffix,line,column = LOC[dest]
    path = '/home/ubuntu/hl/code_Mainnet/z_vendor/'+suffix
    require(raw==struct.pack('<QQII',0,len(path),line,column), 'Location words')
    require(im.location(dest,rel)==(path,line,column), 'linked Location')
    (offset,(kind,add,_,name,value)), = obj.refs(section).items()
    require((offset,kind)==(0,1), 'Location RELA')
    start = add+value
    require(obj.data[name][start:start+len(path)]==path.encode(), 'source Location')
    return dict(raw=raw.hex(),path=path,source_addend=start,linked_path=hex(rel[dest]))


def compare(im,rel,obj,name,start):
    _,src,refs = obj.function(name)
    dst,helpers,data = {},{},{}
    for off,to in zip(sorted(refs),TARGETS[start],strict=True):
        kind = 9 if to in SLOTS else 4 if to in TOKEN else 2
        dst[off] = (kind,to)
        if kind==2:
            data[hex(to)] = check_data(im,rel,obj,refs[off][3],to)
        else:
            helpers[off] = TOKEN[to]
    result,src = cli.compare_one(im,obj,name,start,dst,helpers)
    linked = bytearray(src)
    for off,(_,va) in dst.items():
        require(linked[off:off+4]==bytes(4),'unlinked field')
        struct.pack_into('<i',linked,off,va-4-start-off)
    require(linked==body(im,start),'reapplied displacements')
    result.update(relinked_sha256=digest(linked),data=data)
    return result,src


def objects(root):
    runtime = [cli.Object(o.read_bytes()) for o in sorted((root/'nv-objects').glob('probe.probe.*.rcgu.o'))]
    rlib = root/'fields/libfields.rlib'
    members = subprocess.check_output(['ar','t',rlib],text=True).splitlines()
    fields = [cli.Object(subprocess.check_output(['ar','p',rlib,m])) for m in members if m.endswith('.o')]
    integer = cli.Object((root/'fields/integer.o').read_bytes())
    return runtime,fields,integer


def find(units, token, exact=False):
    (obj,name), = [(u,n) for u in units for names,_,_ in u.funcs for n in names
                   if (n==token if exact else token in n)]
    return obj,name


def through(units,root,token):
    obj,name = find(units,root,True)
    _,src,refs = obj.function(name) if name.startswith('_ZN') else (None,None,None)
    if refs is None:
        # The plain probe root names also occur in the module paths.
        section, = [s for n,s,_ in obj.symbols if n==name]
        src,refs = obj.data[section],obj.refs(section)
    (off,(kind,add,label,_,_)), = refs.items()
    require((kind,add)==(4,-4) and off+4==len(src) and src[off-1]==0xe9 and token in label,'root')
    return find(units,label,True)


def gap(im,unit,va):
    obj,name = unit
    _,src,refs = obj.function(name)
    target = body(im,va)
    require(len(src)!=len(target), f'review new equal extent {va:#x}')
    return dict(start=va, symbol=name, source_bytes=len(src), target_bytes=len(target),
                source=src.hex(),target=target.hex(),source_relocations=[
                    dict(offset=off,kind=k,addend=a,label=n) for off,(k,a,n,*_) in sorted(refs.items())])


def evaluate(im,rel,root):
    runtime,fields,integer = objects(root)
    selection = {
        SIGNATURE:through(runtime,'signature','record..Signature'),
        RECORD:through(runtime,'record','record..Record'),
        ITEM:through(runtime,'item','record..SignedAction'),
        UINT:find(fields,TOKEN[UINT]), RAW:find(fields,TOKEN[RAW]), DECIMAL:find([integer],WRITE),
    }
    for va,name in [(HASH,'hash'),(VAULT,'vault'),(NUMBER,'number'),(ACTIONS,'actions'),(EXPIRY,'expiry')]:
        obj,symbol = find(fields,'6fields'+str(len(name))+name+'17')
        selection[va] = through(fields,symbol,ENTRY)
    entries,rebuilt = [],bytearray()
    for addr in TARGETS:
        row,src = compare(im,rel,*selection[addr],addr)
        row['source_offset'] = len(rebuilt)
        rebuilt.extend(src)
        entries.append(row)
    # The standalone field builds reach the same two impl-serde functions,
    # and the decimal instruction body also occurs under the expiry writer.
    for va,off,to in ((HASH,218,RAW),(VAULT,214,RAW),(NUMBER,267,UINT)):
        obj,name = selection[va]
        require(obj.function(name)[2][off][2]==selection[to][1], 'hex helper symbol')
    obj,name = selection[EXPIRY]
    decimal = obj.function(name)[2][189][2]
    require(WRITE in decimal and obj.function(decimal)[1]==integer.function(WRITE)[1], 'decimal helper')
    # Do not conflate the two builds. Expose each differing runtime child
    # even where the independent, licensed dependency rebuild qualifies.
    gaps = {'item':gap(im,selection[ITEM],ITEM),'expiry':gap(im,selection[EXPIRY],EXPIRY)}
    for parent,offsets in [
            (RECORD,[(77,HASH),(114,ACTIONS)]),
            (SIGNATURE,[(76,NUMBER),(118,NUMBER),(159,V)]),
            (ITEM,[(80,0x5077ea0),(144,VAULT),(186,0x50979c0),(240,0x5079cc0),(285,0x5079ee0)])]:
        obj,name = selection[parent]
        refs = obj.function(name)[2]
        for off,to in offsets:
            child = refs[off][2]
            require(ENTRY in child,'integrated field call')
            diff = gap(im,find(runtime,child,True),to)
            key = 'integrated_'+hex(to)
            require(gaps.setdefault(key,diff)==diff,'repeated field')
    return dict(records=entries,extent_mismatches=gaps),bytes(rebuilt)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('dirs',type=Path,nargs=2)
    parser.add_argument('--write',action='store_true')
    args = parser.parse_args()
    a,b = args.dirs
    for sub in ('nv-objects','fields/integer.o','fields/libfields.rlib'):
        require(not (a/sub).samefile(b/sub),'independent output paths')
    im = cli.load_image()
    rel = im.relative()
    result,src = evaluate(im,rel,a)
    require((result,src)==evaluate(im,rel,b),'rebuild drift')
    doc = dict(target_sha256=cli.SHA256, **context(im,rel), **result)
    for name,text in [('records.json',json.dumps(doc,indent=2)+'\n'),('rebuilt.hex',src.hex()+'\n')]:
        if args.write:
            (HERE/name).write_text(text)
        require((HERE/name).read_text()==text,name)
    print(cli.SHA256)
    for row in result['records']:
        c = row['comparison']
        print(hex(row['start']),c['raw_equal_bytes'],'of',c['bytes'],'raw,',c['non_relocation_bytes'],
              'outside',len(row['relocations']),'RELAs, all equal after rebinding')
    for label,row in result['extent_mismatches'].items():
        print(label,row['source_bytes'],'vs',row['target_bytes'],'excluded')
    print(len(src),'single-byte mutations checked, two independent builds')


if __name__ == '__main__':
    main()
