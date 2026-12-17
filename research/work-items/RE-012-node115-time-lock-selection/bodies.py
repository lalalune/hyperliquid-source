"""Validate complete ELF FDEs against complete ThinLTO object functions."""
import importlib.util
from replay import HERE, require

spec = importlib.util.spec_from_file_location(
    'bounds', HERE.parent/'RE-012-node115-cli-result-boundaries/verify.py')
cli = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cli)

LIMITED = 0x582a0a0
DEBUG = 0x5a2e340
DISPLAY = 0x5aab090
TABLE = 0x64b0ec0
FIELDS = {
    LIMITED:{26:(2,DEBUG),38:(2,TABLE),45:(2,0x43b857),61:(9,0x64df6f0),103:(2,0x9365e2)},
    DEBUG:{23:(2,0x93c2d7),30:(2,0x93c2d0)},
    DISPLAY:{11:(2,0x93c4d3),25:(9,0x64df720),32:(2,0x4598b0),46:(9,0x64df720)},
}
LITERALS = {0x43b857:b'\xc0\0',0x9365e2:b'[...]',0x93c2d7:b'PublisherVisor',
            0x93c2d0:b'HlVisor',0x93c4d3:b'publisher-visor',0x4598b0:b'hl-visor'}
HELPERS = {0x64df6f0:('4core3fmt5write',0x1680500),
           0x64df720:('9Formatter3pad',0x167fa70)}


def writer_table(obj,section,im):
    require(obj.data[section]==cli.read(im,TABLE,48)==bytes(8)+bytes([16])+bytes(7)+bytes([8])+bytes(31),
            'writer layout')
    refs = obj.refs(section)
    require(set(refs)=={24,32,40},'writer table shape')
    methods = []
    for pos,va,token in [(24,0x14cd3b0,'write_str'),(32,0x57d66c0,'write_char'),(40,0x57d6880,'write_fmt')]:
        k,d,label,_,v = refs[pos]
        require(k==1 and d==v==0 and token in label and im.relative()[TABLE+pos]==va,'writer slot')
        methods.append(dict(offset=pos,symbol=label,target=hex(va)))
    return methods


def check(im,root):
    deps = root/'target/release/deps'
    (program,) = deps.glob('*.verify_peer.*.rcgu.o')
    (runtime,) = deps.glob('*.node_runtime-*.rcgu.o')
    app = cli.Object(program.read_bytes())
    lib = cli.Object(runtime.read_bytes())
    wrapper,_,refs = app.function('LimitedDisplay$LT$T$GT$$u20$as$u20$core..fmt..Debug')
    child = refs[26][3].removeprefix('.text.')
    require('RF$T$u20$as$u20$core..fmt..Debug' in child,'formatter reference')
    records,source = [],b''
    for pc,obj,token in [(LIMITED,app,wrapper),(DEBUG,app,child),
                         (DISPLAY,lib,'VisorKind$u20$as$u20$core..fmt..Display')]:
        name,body,refs = obj.function(token)
        end = im.exact_fde(pc)[1]
        require(end-pc==len(body),'extent')
        target = cli.read(im,pc,len(body))
        expected = FIELDS[pc]
        require(set(refs)==set(expected),'relocation offsets')
        masks,bindings = [],[]
        for pos,(kind,va) in expected.items():
            k,addend,symbol,section,offset = refs[pos]
            require(k==kind and addend==-4 and cli.rel32(target,pc,pos)==va,'binding')
            entry = dict(offset=pos,symbol=symbol,target=hex(va))
            if va==TABLE:
                entry['writer'] = writer_table(obj,section,im)
            elif va==DEBUG:
                require(section=='.text.'+child and offset==0,'formatter')
            elif va in HELPERS:
                part,address = HELPERS[va]
                require(part in symbol and im.relative()[va]==address,'core fmt')
                entry['destination'] = hex(address)
            else:
                lit = LITERALS[va]
                require(obj.data[section][offset:offset+len(lit)]==lit==cli.read(im,va,len(lit)),'literal')
            masks.append(dict(offset=pos,width=4,kind=k,addend=addend))
            bindings.append(entry)
        result = cli.compare(body,target,masks)
        require(result['relocation_qualified'],'normalized bytes')
        mask = {j:p for p in refs for j in range(p,p+4)}
        for j in range(len(body)):
            alt = bytearray(target)
            alt[j] ^= 1
            match = cli.compare(body,alt,masks)['relocation_qualified']
            require(match==(j in mask),'negative control')
            if match:
                p = mask[j]
                require(cli.rel32(alt,pc,p)!=expected[p][1],'altered displacement')
        records.append(dict(start=pc,end=end,symbol=name,source_offset=len(source),
                            target_body_sha256=cli.digest(target),source_body_sha256=cli.digest(body),
                            raw_target=target.hex(),relocations=masks,bindings=bindings,comparison=result,
                            changed_opcode_or_operand=len(body)-len(mask),changed_binding=len(mask)))
        source += body
    return records,source
