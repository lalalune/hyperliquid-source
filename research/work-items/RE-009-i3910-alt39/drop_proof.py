"""Connect the independent 637-byte TransactionWire compiler result to both archive paths."""
from struct import unpack_from

from inputs import BASE, DROP, sha, require, json
from predict import calls

LAYOUT = '4d62e0c41fa6472c185bd397a33033374a09b5309bc1f7efa7f2ed3007d4c215'
VECTOR = '97ce5ba827723bf316a0a8b119088d7959dea22248209017787c3d0d4d231981'
FREE = '714fc5cdd28a2587427c9dac8a25685ec09695a3a21bc9af0eb09b29ae503f61'


def layout(here,compiled):
    data = (here/'layout.json').read_bytes()
    require(sha(data)==LAYOUT,'both TransactionWire objects')
    graph = json.loads(data)
    old,new = [graph[k]['roots']['drop'] for k in ('original','retained')]
    fields = [(k,h,v) for k,h,v,_ in new['relocations']]
    require(old['section']==new['section'] and 'transaction..TransactionWire' in old['section']
            and old['object_frame']['range']==644 and len(bytes.fromhex(old['raw']))==644
            and old['relocations'][-1][0]==602 and new['object_frame']['range']==637
            and bytes.fromhex(new['raw'])==compiled[DROP]['raw'] and fields==compiled[DROP]['fields']
            and all(s=='_rjem_sdallocx' for k,h,v,s in new['relocations'] if h==9),
            'retained authorization span')
    return graph


def corroborate(root,image,md,graph,plan):
    # The node bodies in ROOTS are still absent. Use only disjoint callers,
    # a disjoint serializer and the independently built release function.
    old,new = [graph[k]['roots']['drop'] for k in ('original','retained')]
    table = graph['retained']['sections'][new['relocations'][0][-1]]
    require(len(table['relocations'])==4 and all(
        k==j*4 and h==2 and name==new['section']
        for j,(k,h,v,name) in enumerate(table['relocations'])),'typed drop table')
    labels = [v-k for k,h,v,name in table['relocations']]
    require(labels==plan['tables'][hex(DROP)]['labels'],'typed switch labels')
    buf = (root/BASE/'RE-009-i3910-row-link/objects.json').read_bytes()
    require(sha(buf)==VECTOR,'external vector object')
    vector = json.loads(buf)['vector']
    vec = 0x5b4df60
    require(image.fdes[vec]['end']==vec+431,'archive vector FDE')
    data = bytearray(image.body(vec,431))
    symbols = {}
    for k,s,h,v in vector['fields']:
        require(h in (4,9) and v==-4,'vector field')
        data[k:k+4] = bytes(4)
        symbols[k] = s
    require(data.hex()==vector['body'] and 'transaction..TransactionWire' in symbols[101]
            and 'SystemTxWire' in symbols[400] and 'ReceiptWire' in symbols[293],
            'compiler vector roles')
    evidence = {}
    def check(a,expected):
        raw = image.body(a,image.fdes[a]['end']-a)
        ins = {i.address-a:i for i in md.disasm(raw,a)}
        rows = []
        for off,expr in expected.items():
            i = ins[off]
            op = i.mnemonic+' '+i.op_str
            require(op==expr,'wire '+hex(i.address)+' '+op)
            rows.append(dict(offset=off,op=op,raw=i.bytes.hex()))
        evidence[hex(a)] = rows
        return {k:int(r['destination'],16) for k,r in calls(md,raw,a).items()}
    links = check(vec,{31:'lea rbx, [rbp + 0x120]',67:'add rbx, 0x120',86:'lea r14, [r15 + r15*8]',
                       90:'shl r14, 5',94:'add r14, rbp',97:'mov rdi, r14',100:'call '+hex(DROP),
                       107:'cmp rax, qword ptr [r14 + 0xe0]'})
    release = (root/BASE/'RE-002-node115-jemalloc-source-link/linked-code.bin').read_bytes()[84307:84472]
    slot = int(plan['destructor']['slot'],16)
    fn = int(plan['destructor']['release'],16)
    require(all(links[j]==slot for j in (202,253,374)) and sha(release)==FREE
            and image.body(fn,165)==release,'independent _rjem_sdallocx')
    key = check(0x5b69490,{4:'je 0x52818e0',25:'mov edx, 0x11',68:'je 0x52818e0'})
    check(0x52818e0,{25:'mov r14, qword ptr [rdx + 8]',29:'mov rdx, qword ptr [rdx + 0x10]',
                      36:'shl rbp, 7',196:'call 0x5b64580',249:'call 0x5b64580',
                      268:'sub r12, -0x80',509:'call 0x5b64580'})
    fields = check(0x5b64580,{17:'mov r14, rsi',47:'mov edx, 6',160:'mov rsi, r14',
                             223:'lea rsi, [r14 + 0x68]',288:'mov rax, qword ptr [r14 + 0x60]',
                             326:'movzx r12d, byte ptr [r14 + 0x7c]',432:'lea rsi, [r14 + 0x20]',
                             456:'add r14, 0x40'})
    names = {128:'chainId',196:'address',261:'nonce',341:'yParity',409:'r',463:'s'}
    for addr,text in [(key[18],'authorizationList')]+[(fields[j],name) for j,name in names.items()]:
        require(image.data.startswith(text.encode(),image._offset('.rodata',addr)),'wire literal '+text)
    ins = [i for i in md.disasm(bytes.fromhex(new['raw']),0) if i.address==587]
    require(len(ins)==1 and ins[0].mnemonic=='shl' and ins[0].op_str=='rsi, 7','128-byte release')
    return dict(compiler=new['section'],unpatched_size=old['object_frame']['range'],
                unpatched_sha256=sha(bytes.fromhex(old['raw'])),publisher=hex(vec),
                vector_symbol=symbols[101],labels=labels,layout_sha256=LAYOUT,vector_sha256=VECTOR,
                jemalloc_sha256=FREE,authorization_list='authorizationList',
                fields=[dict(name=n,offset=k) for n,k in zip(names.values(),[0,104,96,124,32,64])],
                element_size=128,sites=evidence)
