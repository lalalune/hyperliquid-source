"""MIT. RE-001 #3929. Resolve args_os and distinguish duplicate cleanup bodies."""
import capstone
import contextlib
import io
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
prev = here.parent/"lookup-callers"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    base = runpy.run_path(str(prev/"check.py"))
p, check, b, w, builds, objects, native, prior, slot, digest = (
    base[k] for k in "p check b w builds objects native prior slot digest".split())
check(log.getvalue() == (prev/"offline.log").read_text(encoding="utf-8"), "lookup replay")
print(p["pin"], digest(log.getvalue().encode()))
init, start, args, grow = 0x5ca55c0, 0x5c99970, 0x5c9a530, 0x5c8b150
string, line, os_string, pair = seq = [0x5c73870, 0x5c73900, 0x5c73990, 0x5c73a20]
calls = [(0x1568de0, 0x156971c, 0x1568e18), (0x165de90, 0x165dfaa, 0x165deb9),
         (0x2aeaef0, 0x2af0654, 0x2aeb443), (0x2cb6500, 0x2cbbbdf, 0x2cb6a56)]
bounds = {a: {"end":z} for a,z,_ in calls}
bounds[0x165dfb0] = {"end":0x165e513}
p["extents"]({**bounds, **{a:w[a] for a in [init,start,args,grow,0x5c84120,*seq]}})
cells = {}
for name, va in p["data"].items():
    if "3imp4ARG" in name:
        cells[name[5:]] = va
argc, argv = sorted(cells, key=cells.get)
check("ARGC" in argc and "ARGV" in argv, "cell order")
wrapper = w[init]["label"].split()[-1]
check(p["rel"][0x63f36c8] == init, "init slot zero")
row, = base["trace"]["pid"]["entries"](".init_array.00099")
check(row[2] == "R_X86_64_64" and row[4:] == [wrapper, "+", "0"], "init relocation")
for a, sym, offsets in [(init, wrapper, (6,13)), (start, "_RNvNtCsjrHSEGnQ3l9_3std2rt19lang_start_internal", (0x49a,0x4a5))]:
    raw, fields = builds(objects, sym)
    for i,name in zip(offsets,(argc,argv)):
        check((i,"R_X86_64_PC32",name,-4) in fields, "writer")
        site = native(a)[i-3:i+4]
        check(site == raw[i-3:i]+struct.pack("<i", cells[name]-a-i-4), "store")
        print(hex(a+i-3), site.hex(), name, hex(cells[name]))
    if a == init:
        check(prior(w[a],len(raw)) == native(a), "initializer")
# The two 134-byte templates cannot identify the cleanup destination alone.
keys = [k for k in p["sections"] if k.startswith(".text.")]
index = keys.index(".text."+p["records"][line]["symbol"])
group = keys[index-1:index+3]
check(group[-1] == ".text."+p["records"][pair]["symbol"] and
      "6string6String" in group[0] and "8OsString" in group[2], "neighbors")
for a,k in zip(seq,group):
    off,size,align = p["sections"][k]
    check(align == 16 and a-line == off-p["sections"][group[1]][0]
          and size == len(native(a)), "layout")
    print(hex(a), hex(off), size, k, digest(native(a)))
one, two = [builds(objects, group[i][6:]) for i in (0,2)]
check(one == two and one[1] == [(i,"R_X86_64_GOTPCREL","_rjem_sdallocx",-4)
                               for i in (37,115)], "duplicate drop")
for a in (string,os_string):
    buf = bytearray(one[0])
    for i,*_ in one[1]:
        struct.pack_into("<i", buf, i, slot(0x635de30)-a-i-4)
    check(buf == native(a) == prior(w[a],len(buf)), "drop")
    print(hex(a), "duplicate", buf.hex())
check(prior(w[grow],len(native(grow))) == native(grow), "growth")
# The target has three GOT slots for this function. Resolve the symbol
# using the disjoint gimli Stash::allocate body before reading args_os.
stash = 0x5c84120
template, relocs = builds(objects, p["records"][stash]["symbol"])
check(digest(template) == p["records"][stash]["source_body_sha256"], "stash")
check((104,"R_X86_64_GOTPCREL",w[grow]["label"].split()[-1],-4) in relocs, "grow")
edge = native(stash)[102:108]
check(edge[:2] == template[102:104] == b"\xff\x15", "witness")
chosen = stash+108+struct.unpack_from("<i",edge,2)[0]
options = sorted(s for s,v in p["rel"].items() if 0x64df458 <= s < 0x64ee158 and v == grow)
check(chosen in options and len(options) == 3, "slot alternatives")
print(hex(stash+102), edge.hex(), [hex(s) for s in options])
print(hex(grow), hex(chosen), digest(native(grow)))
code = base["place"](args, {20:(argv,cells[argv]),46:(argc,cells[argc]),
                            358:(w[grow]["label"].split()[-1],chosen),
                            **{i:(group[2][6:],os_string) for i in (441,461)}})
for s in options:
    bad = code.copy()
    struct.pack_into("<i", bad,358,s-args-362)
    check((bad == native(args)) == (s == chosen), "grow alias")
print("rejected both other growth slots")
for i in (441,461):
    bad = code.copy()
    struct.pack_into("<i",bad,i,string-args-i-4)
    check(bad != native(args), "alternative drop")
print("rejected alternate String placement at both cleanup sites")
check(code[28:33] == bytes.fromhex("4885c0742a") and code[75:84] == bytes.fromhex("ba0800000031db31c0"), "null argv")
limit, = struct.unpack_from("<Q", code,35)
check(limit*24 < 2**63 <= (limit+1)*24, "count limit")
check(code[84:107] == bytes.fromhex("488d0c5b488d0cca488917488957084889471048894f18"), "iterator")
print("null argv", [8,8,0,8], "max count", limit, "first overflow", limit+1)
decoder = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
for a,z,site in calls:
    code = b[a-4096:z-4096]
    check(any(i == site and op == "call" for i,_,op,_ in decoder.disasm_lite(code,a)), "call boundary")
    edge = code[site-a:site-a+6]
    check(edge == b"\xff\x15"+struct.pack("<i",slot(args)-site-6), "collector edge")
    print(hex(a),digest(code),hex(site),edge.hex(),hex(slot(args)))
handoff = b[0x165deb4-4096:0x165ded1-4096]
check(handoff[:5] == bytes.fromhex("488d7c2408") and
      handoff[11:] == bytes.fromhex("488d742428488d5424084889dfe8")+struct.pack("<i",0x165dfb0-0x165ded1), "same buffer")
print("0x165deb4",handoff.hex(),"0x165dfb0")
consumer = b[0x165dfb0-4096:0x165e0a4-4096]
check(consumer[17:20] == bytes.fromhex("4989d7"), "iterator argument")
step = consumer[-22:]
check(step == bytes.fromhex("498b4708493b47180f84a9010000488d481849894f08"), "cursor update")
print(hex(0x165dfc1),consumer[17:20].hex(),hex(0x165e08e),step.hex())
check(0x165e09c+struct.unpack_from("<i",step,10)[0] == 0x165e245, "empty branch")
# Evaluate only the observed cursor branch on synthetic buffers.
for count in [0,1,2]:
    first = 8 if count == 0 else 4096
    state = struct.pack("<4Q", first,first,count,first+24*count)
    cursor, end = [struct.unpack_from("<Q",state,step[i])[0] for i in (3,7)]
    path = []
    for _ in range(count+1):
        if cursor == end:
            break
        path.append(cursor)
        cursor += step[17]
    check(cursor == end and len(path) == count, "cursor boundary")
    print("static projection",state.hex(),path,"exhausted",cursor)
