from pathlib import Path
import sys, json
h = Path(__file__).resolve().parent
sys.path.insert(0, str(h.parent/'integrated-vectors'))
from check import Object, at, im, slots, measure, require, sha, relative

def extract(folder):
    names = {}
    all_symbols = {}
    for path in sorted(folder.glob("main.*.o")):
        data = path.read_bytes()
        if not data.startswith(b'\x7fELF'):
            continue
        obj = Object(data)
        for name,s,pos in obj.labels:
            if s and name:
                all_symbols[name] = obj,s,pos
            if name and s and name != s and not pos:
                names[name] = obj,s

    def one(tag):
        hit, = [v for n,v in names.items() if tag in n]
        return hit

    def edge(pair, offset, kind=2, add=-4):
        obj,s = pair
        (k,d,n,key,pos), = [(k,d,*ref) for o,k,d,ref in obj.edges(s) if o == offset]
        require((k,d) == (kind,add), "field")
        if key:
            return (obj,key),pos
        obj,s,p = all_symbols[n]
        return (obj,s),p+pos

    def link(pair, offset, kind=2, add=-4):
        dest,pos = edge(pair,offset,kind,add)
        require(not pos, "interior")
        return dest

    caller = one('5exact6select17')
    adapter = link(caller,50,4)
    scan = link(adapter,63,9)
    require(adapter == one('4main4scan17') and scan == one('12scan_message17'), "scan")
    code = scan[0].functions[scan[1]][1]
    print("scan_message",len(code),sha(code),code[2916:3205].hex())
    require(code[3073:3085] == bytes.fromhex('48c78424f001000010270000'), "budget")
    for off,addr,size in [(2962,0x436987,49),(3126,0x43b857,2),(3189,0x7c7014,5)]:
        (obj,s),pos = edge(scan,off)
        raw = obj.data[s][pos:pos+size]
        print(hex(addr),raw.hex(),at(im,addr,size).hex())
        require(raw == at(im,addr,size), "template")
    args = link(scan,3104,9)
    write = link(scan,3148,9)
    require(args == one('9ArgumentsNtB5_7Display3fmt') and write == one('3fmt5write'), "fmt")
    require(link(args,19,9) == write and slots[0x64df6f0] == 0x1680500 and
            slots[0x64e0120] == 0x1688720, "inner write")
    vt = link(scan,3119)
    table = vt[0].data[vt[1]]
    print("writer",table.hex())
    require(table == at(im,0x6482698,48), "writer table")
    methods = [link(vt,i,1,0) for i in (24,32,40)]
    require([slots[0x6482698+i] for i in (24,32,40)] == [0x14cd3b0,0x41c6bb0,0x41c6cf0], "methods")
    require(methods[0] == one('LimitedWriter') and link(methods[2],9) == vt and
            link(methods[2],15,9) == write, "recursive writer")
    return [measure(0x14cd3b0,73,*methods[0],{},False),
            measure(0x41c6bb0,251,*methods[1],{},'rust-core'),
            measure(0x41c6cf0,19,*methods[2],{9:(2,0x6482698),15:(9,0x64df6f0)},'rust-core'),
            measure(0x1688720,23,*args,{19:(9,0x64df6f0)},'rust-core'),
            measure(0x1680500,448,*write,{},'rust-core')]

w = Path(sys.argv[1])
rows = extract(w/'first')
require(rows == extract(w/'second'), "drift")
data = b''
records = []
for row,raw in rows:
    row["offset"] = len(data)
    data += raw
    records.append(row)
for file,value in [('compiler.hex',data.hex()),('records.json',json.dumps(records,indent=2))]:
    if '--record' in sys.argv:
        (h/file).write_text(value+'\n')
    require((h/file).read_text() == value+'\n', "record")

# Derive expected bytes directly from the target template and UTF-8
# continuation predicate. No Rust Debug output supplies the oracle.
import subprocess, tempfile
template = at(im,0x436987,49)
prefix = template[1:1+template[0]]
require(template[1+len(prefix):] == b'\xc0\x01 \xc0\0', "fields")
budget = int.from_bytes(at(im,0x41ca90e,4),'little')
suffix = at(im,0x7c7014,5)
require(at(im,0x14cd3d0,6) == bytes.fromhex("803c0ebf7f0c"), "continuation")
require(relative(im,0x4469501,b'\x48\x8d\x05') == 0x41ca900, "display")
require(im.exact_fde(0x41ca900) == (0x41ca900,0x41ca978), "display extent")
for site,opcode,dest in [(0x41ca917,"488b05",0x64e0120),(0x41ca923,"488d35",0x6482698),
                         (0x41ca92a,"488d15",0x43b857),(0x41ca93b,"ff15",0x64df6f0),
                         (0x41ca964,"488d35",0x7c7014)]:
    require(relative(im,site,bytes.fromhex(opcode)) == dest, "display operand")
require(at(im,0x41ca949,8) == bytes.fromhex("48837c2410007407"), "zero branch")
print("target display",at(im,0x41ca900,120).hex())
binary = (w/'cases').resolve()
for side,n in enumerate([56,32]):
    # A list is exactly n * stride bytes, including framing.
    stride = 180
    start = len(prefix) + side*(n*stride+1)
    index,within = divmod(budget-start,stride)
    require(0 <= index < n, "wrong vector")
    for literal,escaped in [('é','é'),('界','界'),('🦀','🦀'),('\n',r'\n'),('\x1f',r'\u{1f}')]:
        token = escaped.encode()
        for cut in range(len(token)+1):
            lead = b'a'*(within-2-cut)
            tail = b'/checkpoint/7'
            fill = b'z'*(stride-4-len(lead+token+tail))
            root = lead.decode()+literal+fill.decode()
            row = b'"'+lead+token+fill+tail+b'"'
            vector = b'['+b', '.join([row]*n)+b']'
            require(len(vector) == stride*n, "stride")
            full = prefix+vector+b' '+vector
            require(full[budget-cut:budget-cut+len(token)] == token, "cut")
            end = budget
            while 0x80 <= full[end] <= 0xbf:
                end -= 1
            expected = full[:end]+suffix
            with tempfile.TemporaryDirectory(dir=w) as temp:
                outer = Path(temp)/root/'checkpoint'
                outer.mkdir(parents=True)
                for i in range(n):
                    (outer/('0'*i+'7')).mkdir()
                actual = subprocess.check_output([binary,root],cwd=temp)
            require(actual == expected, "diagnostic")
            require(actual != full[:end-1]+suffix, "early cut")
            require(actual != full[:end] and actual != full[:budget+1]+suffix, "suffix and excess")
            if end != budget:
                require(actual != full[:budget]+suffix, "split scalar")
            print(side,index,repr(literal),cut,end,actual[-14:].hex(),sha(actual))
