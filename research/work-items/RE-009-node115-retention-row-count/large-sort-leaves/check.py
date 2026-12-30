"""Checkpoint stable-sort pivot and small-sort operands, Linux x86-64."""
from pathlib import Path
import json
import sys
import capstone

q = Path(__file__).resolve().parent
sys.path.insert(0, str(q.parents[1] / "RE-009-node115-db-shard-guards"))
from verify import Object, SHA256, at, compare, import_name, load_image, relative, require, sha

im = load_image()
slots = im.relative()
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
print(SHA256, sys.version.split()[0], capstone.__version__)
pivot, small, quick = 0x435f050, 0x43906e0, 0x42edcb0
for a, size in [(0x38c51f0,1268),(0x36f2690,292),(0x3e3f6f0,1630),(quick,1289)]:
    require(im.exact_fde(a) == (a,a+size), "caller bounds")
    code = at(im,a,size)
    print(hex(a), size, sha(code))
    for i in md.disasm(code,a):
        if i.mnemonic == "call" or i.address in (0x38c55e0,0x38c55e4,0x42edccf,0x42edcd3,0x42edd28,0x42edd2c):
            print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str)
for site, slot, dest in [(0x38c565a,0x64e9268,0x36f2690)] + [
        (x,0x64e9d80,quick) for x in (0x3e3f863,0x3e3fb30,0x3e3fb98,0x3e3fd36,0x42edf78)]:
    require(relative(im,site,b'\xff\x15') == slot and slots[slot] == dest, "indirect edge")
for site,dest in [(0x36f2758,0x3e3f6f0),(0x42edd6b,pivot),(0x42ee165,small)]:
    require(relative(im,site,b'\xe8') == dest, "direct edge")
require(import_name(im,0x64df508) == 'memcpy', "copy import")
require(import_name(im,relative(im,0x63f0a50,b'\xff\x25'),True) == '_Unwind_Resume', "resume PLT")
msg = b'user-provided comparison function does not correctly implement a total order'
require(slots[0x64dfb58] == 0x1686060 and relative(im,0x1686064,b'\x48\x8d\x3d') == 0x478e58
        and at(im,0x478e58,len(msg)) == msg, "ordering panic")

def extract(path):
    funcs = {}
    for f in path.glob("probe.probe.*.o"):
        obj = Object(f.read_bytes())
        for sec,(label,body,_) in obj.functions.items():
            if any(key in label for key in ('median3_rec','small_sort_general','9quicksort9')):
                edges = [(o,k,d,n,p) for o,k,d,(n,_,p) in obj.edges(sec)]
                funcs[label] = body, edges
    return funcs

w = Path(sys.argv[1])
funcs = extract(w/"a")
require(funcs == extract(w/"b") and len(funcs)==3, "build drift")
caller, = [n for n in funcs if '9quicksort9' in n]
cb,ce = funcs[caller]
require(len(cb)==1289, "quicksort length")
mask = {j for o,*_ in ce for j in range(o,o+4)}
diff = [i for i,(x,y) in enumerate(zip(cb,at(im,quick,len(cb)))) if i not in mask and x!=y]
print("unplaced quicksort",sha(cb),"non-field differences",diff)
require(len(diff)==18, "negative control")
records = []
blob = b''
for a,key,size in [(pivot,'median3_rec',197),(small,'small_sort_general',1364)]:
    label, = [n for n in funcs if key in n]
    require('node115_checkpoint_discovery' in label and any(n.removeprefix('.text.') == label
            for _,_,_,n,_ in ce), "checkpoint quicksort call")
    body,edges = funcs[label]
    require(len(body)==size and im.exact_fde(a)==(a,a+size), "full body")
    native = at(im,a,size)
    refs = ({o:(label,None,pivot) for o in [72,98,128]} if a==pivot else
            {1330:('panic_on_ord_violation',0x64dfb58,0x1686060),1352:('memcpy',0x64df508,'memcpy'),
             1360:('_Unwind_Resume',None,0x63f0a50)})
    require(list(refs)==[e[0] for e in edges], "field set")
    fields = []
    for o,k,d,n,p in edges:
        sym,slot,to = refs[o]
        require(sym in n and (k,d,p)==(9 if slot else 4,-4,0), "relocation identity")
        fields.append(dict(offset=o,kind=k,width=4,addend=d,symbol=n,slot=hex(slot) if slot else None,
                           destination=hex(to) if isinstance(to,int) else to))
    result = compare(body,native,fields)
    require(result['relocation_qualified'], "non-fields")
    mask = {j for o in refs for j in range(o,o+4)}

    def valid(t):
        return len(t)==size and all(i in mask or x==y for i,(x,y) in enumerate(zip(t,body))) and all(
            a+o+4+int.from_bytes(t[o:o+4],'little',signed=True)==(slot or to) for o,(_,slot,to) in refs.items())

    require(valid(native) and not valid(native[:-1]), "extent")
    for i in range(size):
        bad = bytearray(native)
        bad[i] ^= 1
        require(not valid(bad), "corruption")
    print(hex(a),result,"rejected",size,"bit flips and truncation")
    for i in md.disasm(native,a):
        print(hex(i.address),i.bytes.hex(),i.mnemonic,i.op_str or '-')
    records.append(dict(target_sha256=SHA256,address=hex(a),size=size,target_body_sha256=sha(native),
                        source="compiler.hex",offset=len(blob),source_length=size,source_sha256=sha(body),
                        dependency="rust-core",label=label,raw_match=body==native,fields=fields,comparison=result))
    blob += body
for file,text in [("compiler.hex",blob.hex()),("records.json",json.dumps(records,indent=2))]:
    if "--record" in sys.argv:
        (q/file).write_text(text+"\n", encoding="utf-8")
    require((q/file).read_text(encoding="utf-8")==text+"\n", "record drift")
