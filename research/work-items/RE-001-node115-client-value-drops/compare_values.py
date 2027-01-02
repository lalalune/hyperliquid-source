"""RE-001 #3929. Static replay of nested client releases. MIT."""
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-001-node115-consensus-timeout-chain"))
from compare_chain import (Image, SHA, TARGET, load, load_fdes, eh_frame_records,
                           raw, fields, read, sha, dest, unwind, inv, CACHE_SHA)
from flow import FREE, CLEAN, RESUME
sys.path.insert(0, str(HERE.parent / "RE-001-node115-client-arc-owners"))
import compare_owners as owners

VECTOR, THIRD, LAST = 0x5b22940, 0x5b0a910, 0x5b29300
VEC1, VEC2 = 0x4f35a30, 0x5b273d0
TREE, DEQUE = 0x51c3c40, 0x57e35b0
SECOND, OTHER = 0x51af5c0, 0x57d6fe0
TAIL, REST, ITER = 0x51c87d0, 0x57e5c90, 0x51e48d0
FIRST, NEXT, COUNT, BUF = 0x64e4cb0, 0x64e4ca0, 0x64e4ca8, 0x64e4cb8
CLOSE, STOP = 0x581b8c0, 0x581c340
POP, READ = 0x5819b20, 0x5819960
MALLOC, ERROR, ADD, NONE = 0x64df480, 0x64df490, 0x64df520, 0x64df830
BLOCK, LIST = 0x64b68e0, 0x64b0d50
SLOTS = {FIRST:0x5a8b950, NEXT:0x5a8c3e0, COUNT:0x5a8c0f0, BUF:0x5a8e7c0,
         FREE:0x635de30, CLEAN:0x1680cab, MALLOC:0x6355830, ERROR:0x141e251,
         ADD:0x1681da0, NONE:0x1680c10}
releases = [FIRST, COUNT]
outer = [STOP, NEXT, COUNT, NEXT, COUNT, RESUME, CLEAN, CLEAN]
end = [FREE, FREE, ITER]
channel = [BUF, FREE, FREE, FREE, RESUME, CLEAN]
close = [MALLOC, ERROR, BLOCK, ADD]
pop = [FREE, LIST, NONE]
P, Q = 0x64a36e8, 0x64a37a8
LINKS = {
    ITER:[FREE]*4+[P,NONE,Q,NONE],
    TREE:[CLOSE, *releases, SECOND, *end, *releases, SECOND, CLEAN, CLEAN, CLEAN,
          TAIL, RESUME, CLEAN],
    DEQUE:[CLOSE, *releases, OTHER, REST, *releases, OTHER, CLEAN, CLEAN, CLEAN,
           REST, RESUME, CLEAN],
    VECTOR:[CLOSE, *releases, THIRD, LAST, *releases, THIRD, CLEAN, CLEAN, CLEAN,
            LAST, RESUME, CLEAN],
    VEC1:[VECTOR,FREE,VECTOR,FREE,RESUME,CLEAN],
    VEC2:[VECTOR,FREE,VECTOR,FREE,RESUME,CLEAN],
    THIRD:outer, LAST:end,
    SECOND:outer, OTHER:outer, TAIL:end, REST:end,
    SLOTS[FIRST]:[BUF, POP, *channel], SLOTS[NEXT]:[BUF, READ, *channel],
    SLOTS[COUNT]:[FREE], SLOTS[BUF]:[FREE, FREE],
    CLOSE:close, STOP:close, POP:pop, READ:pop,
}
TOKENS = {TREE:"$LT$nested..Value$", DEQUE:"u64$C$nested..Value", SECOND:"nested..Counted",
          OTHER:"nested..Counted", TAIL:"nested..Tail", REST:"nested..Tail", ITER:"10dying_next",
          CLOSE:"5close", STOP:"5close", POP:"3pop", READ:"3pop", FREE:"_rjem_sdallocx",
          CLEAN:"panic_in_cleanup", RESUME:"_Unwind_Resume", MALLOC:"_rjem_malloc",
          ERROR:"handle_alloc_error", ADD:"panic_const_add_overflow", NONE:"unwrap_failed"}
TOKENS.update({VECTOR:"$LP$i64$C$nested..Value",VEC1:"vec..Vec$LT$$LP$i64",
               VEC2:"vec..Vec$LT$$LP$i64",THIRD:TOKENS[SECOND],LAST:TOKENS[TAIL]})
TOKENS.update({SLOTS[s]:"9drop_slow" for s in (FIRST,NEXT,COUNT,BUF)})
LOCATIONS = {BLOCK:("block.rs",361,36), LIST:("list.rs",416,45)}


def collect(root):
    items = {}
    for path in sorted(root.glob("nested.*rcgu.o")):
        if not path.name.startswith(("nested.nested.", "nested.up.")):
            continue
        obj = load(path)
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_shndx"] == "SHN_UNDEF" or not sym.name:
                continue
            if sym["st_info"]["type"] not in ("STT_FUNC", "STT_OBJECT"):
                continue
            sec = obj.get_section(sym["st_shndx"])
            if not ((sym.name.startswith("anon.") and sym["st_size"]==24) or any(t in sym.name for t in TOKENS.values())):
                continue
            if not (sym["st_value"] == 0 and sym["st_size"] == sec.data_size):
                raise AssertionError((sym.name, sec.name))
            if not (sym.name not in items):
                raise AssertionError()
            items[sym.name] = obj, sec
    return items


def location(img, items, name, d):
    obj, sec = items[name]
    b = sec.data()
    t = read(img,d,24)
    if not (len(b) == 24 and b[:8] == t[:8] == bytes(8) and b[16:] == t[16:]):
        raise AssertionError()
    file, line, col = LOCATIONS[d]
    n, r, c = struct.unpack_from("<QII",b,8)
    if not ((r,c) == (line,col)):
        raise AssertionError()
    rel, = obj.get_section_by_name(".rela"+sec.name).iter_relocations()
    if not ((rel["r_offset"],rel["r_info_type"],rel["r_addend"]) == (0,1,0)):
        raise AssertionError()
    sym = obj.get_section_by_name(".symtab").get_symbol(rel["r_info_sym"])
    offset = sym["st_value"]
    src = obj.get_section(sym["st_shndx"]).data()[offset:offset+n]
    target = read(img,img.relative[d],int.from_bytes(t[8:16],"little"))
    suffix = ("/src/sync/mpsc/" + file).encode()
    if not (len(src) == n and src.endswith(b"/tokio-1.53.1"+suffix)):
        raise AssertionError()
    if not (target.endswith(b"/tokio"+suffix)):
        raise AssertionError()
    return [d,b.hex(),t.hex(),img.relative[d],suffix.decode(),r,c]


def comparison(img, ends, frames, a, obj, sec, items, names):
    b = sec.data()
    t = read(img,a,ends[a]-a)
    row = raw(obj,sec)
    if not (sec.name == ".text."+names[a] and len(b)==len(t)):
        raise AssertionError()
    mask = set()
    locations = []
    for (o,k,add,field_symbol),field,d in zip(fields(obj,sec),row["fields"],LINKS[a],strict=True):
        n = field[3]
        if not (b[o:o+4]==bytes(4) and add==-4):
            raise AssertionError()
        if d in (P,Q):
            if not (k==2 and b[o-3:o]==bytes.fromhex("488d3d")):
                raise AssertionError()
            locations.append(owners.location(img,obj,field_symbol,d))
        elif d in LOCATIONS:
            if not (k==2 and b[o-3:o]==bytes.fromhex("488d3d")):
                raise AssertionError()
            locations.append(location(img,items,n,d))
        else:
            addr = SLOTS.get(d,d)
            if not (TOKENS[addr if addr in LINKS else d] in n):
                raise AssertionError()
            if not (names.setdefault(addr,n)==n):
                raise AssertionError()
            if d in SLOTS:
                if not (k==9):
                    raise AssertionError()
                if (a,o) in ((ITER,233),(ITER,499),(POP,126),(READ,126),(CLOSE,97),(STOP,97),
                             (SLOTS[FIRST],44),(SLOTS[FIRST],138),
                             (SLOTS[NEXT],38),(SLOTS[NEXT],136)):
                    if not (b[o-2]==0x8b and b[o-1]&0xc7==5):
                        raise AssertionError()
                else:
                    if not (b[o-2:o] in (b"\xff\x15",b"\xff\x25")):
                        raise AssertionError()
            else:
                if not (k==4 and b[o-1] in (232,233)):
                    raise AssertionError()
                if not (img.within(d,".plt") if d==RESUME else d in ends):
                    raise AssertionError()
        mask.update(range(o,o+4))
    if not (len(mask)==4*len(LINKS[a])):
        raise AssertionError()

    def fixed(x):
        return len(x)==len(b) and all(v==x[i] or i in mask for i,v in enumerate(b))

    def vector(x,p):
        return [dest(x,p,o) for o,*_ in row["fields"]]

    def matches(x):
        return fixed(x) and vector(x,a)==LINKS[a]

    if not (matches(t) and not matches(t[:-1]) and not matches(t+b"\0")):
        raise AssertionError()
    for i,v in enumerate(t):
        if not (not matches(t[:i]+bytes([v^1])+t[i+1:])):
            raise AssertionError()
    candidates = [p for p,e in ends.items() if e-p==len(t)]
    hits = [[p,*vector(x,p)] for p in candidates if fixed(x:=read(img,p,len(t)))]
    bound = [p for p,*v in hits if v==LINKS[a]]
    if not (a in bound):
        raise AssertionError()
    u = unwind(img,obj,sec,frames[a])
    row.update(start=a,end=ends[a],target=t.hex(),links=LINKS[a],locations=locations,
               same_size=len(candidates),fixed_hits=hits,bound=bound,unwind=u,
               raw=sum(v==w for v,w in zip(b,t)),fixed=len(b)-len(mask))
    print(hex(a),len(t),row["raw"],row["fixed"],len(LINKS[a]),len(hits),len(bound),
          len(u["lsda_hex"])//2,u["same_fixed"])
    return row


def incoming(img, ends):
    prior = owners.HERE/"records.json"
    if not (sha(prior.read_bytes())=="25e0332e992386b4984dde01ecb838bc09e729f283758ec4175435ee5032dfa6"):
        raise AssertionError()
    rows = json.loads(prior.read_bytes())["windows"]
    if not (sha(inv.CACHE.read_bytes())==CACHE_SHA):
        raise AssertionError()
    targets = {TREE,DEQUE,FIRST,SECOND,OTHER,TAIL,REST,VECTOR,THIRD,LAST,VEC1,VEC2}
    sites = {a:[] for a in targets}
    with inv.CACHE.open() as f:
        if not (json.loads(next(f))==[SHA,"5.0.7"]):
            raise AssertionError()
        for line,(a,e) in zip(f,ends.items(),strict=True):
            p,q,_,refs = json.loads(line)
            if not ((a,e)==(p,q)):
                raise AssertionError()
            for off,k,d in refs:
                if d not in sites:
                    continue
                pc = a+off
                if not (k in ("call","jump","branch_slot")):
                    raise AssertionError()
                b = read(img,pc,6 if k=="branch_slot" else 5)
                if not (dest(b,pc,len(b)-4)==d):
                    raise AssertionError()
                sites[d].append([a,e,pc,k,b.hex()])
    for a in (owners.TREE,owners.GUARD,owners.QUEUE,owners.WRAP):
        row = rows[hex(a)]
        if not (row["end"]==ends[a] and read(img,a,ends[a]-a).hex()==row["target"]):
            raise AssertionError()
        for (o,*_),d in zip(row["fields"],row["links"],strict=True):
            if d in (TREE,DEQUE):
                if not (any(r[0]==a and r[2]==a+o-1 for r in sites[d])):
                    raise AssertionError()
    if not ({r[0] for r in sites[VECTOR]}=={VEC1,VEC2}):
        raise AssertionError()
    for a,d in [(THIRD,VECTOR),(LAST,VECTOR),(SECOND,TREE),(TAIL,TREE),(OTHER,DEQUE),(REST,DEQUE)]:
        if not ({r[0] for r in sites[a]}=={d}):
            raise AssertionError()
    for a in sorted(sites):
        print("incoming",hex(a),len(sites[a]),len({r[0] for r in sites[a]}))
    return sites


def measure(root):
    img = Image(TARGET.read_bytes())
    if not (sha(img.data)==SHA):
        raise AssertionError()
    print("node 115",SHA)
    ends = dict(load_fdes(img.data))
    frames = {r["start"]:dict(r,end=ends[r["start"]]) for r in eh_frame_records(img.data)[1]
              if r["start"] in LINKS}
    if not (all(img.relative[s]==p and p in ends for s,p in SLOTS.items())):
        raise AssertionError()
    modes = {a:"tree" for a in LINKS}
    modes.update({DEQUE:"deque",OTHER:"deque",REST:"deque",ITER:"iterator"})
    modes.update({a:"vector" for a in (VECTOR,THIRD,LAST,VEC1,VEC2)})
    modes.update({SLOTS[s]:"channels" for s in (FIRST,NEXT,COUNT,BUF)})
    builds = {mode:collect(root/mode) for mode in set(modes.values())}
    names, windows, negative = {}, {}, {}
    print("start bytes raw fixed fields hits bound LSDA same_fixed_FDE")
    for a in [TREE,DEQUE,VEC1,VEC2,VECTOR,THIRD,LAST,SECOND,OTHER,TAIL,REST,SLOTS[FIRST],SLOTS[NEXT],
              SLOTS[COUNT],SLOTS[BUF],CLOSE,STOP,POP,READ,ITER]:
        mode = modes[a]
        items = builds[mode]
        if a in (TREE,DEQUE,VEC1,VEC2):
            names[a], = [n for n in items if TOKENS[a] in n]
        obj,sec = items[names[a]]
        row = comparison(img,ends,frames,a,obj,sec,items,names)
        row["mode"] = mode
        windows[hex(a)] = row
    if not (names[VECTOR]!=names[DEQUE]):
        raise AssertionError()
    if not (names[THIRD]==names[OTHER]==names[SECOND]):
        raise AssertionError()
    if not (names[LAST]==names[REST]==names[TAIL]):
        raise AssertionError()
    for a in (TREE,DEQUE,VECTOR,SLOTS[FIRST],ITER):
        if not (windows[hex(a)]["bound"]==[a]):
            raise AssertionError()
    for a,b in [(DEQUE,VECTOR),(SECOND,THIRD),(TAIL,LAST)]:
        rec = windows[hex(a)]
        if not ([b,*LINKS[b]] in rec["fixed_hits"]):
            raise AssertionError()
        if not ((b in rec["bound"])==(a!=DEQUE)):
            raise AssertionError()
    for key,row in windows.items():
        u = row["unwind"]
        if int(key,16)==ITER:
            if not (bytes.fromhex(u["source_hex"])[21:]==bytes.fromhex(u["target_hex"])[21:]+bytes(4)):
                raise AssertionError()
        else:
            if not (u["same_fixed"]):
                raise AssertionError()
    for a,mode,size in [(TREE,"flat",464),(DEQUE,"eager",491),(ITER,"tree",958),
                        (SLOTS[FIRST],"tree",164),(SLOTS[NEXT],"tree",164)]:
        items = collect(root/mode)
        (obj,sec), = [v for n,v in items.items() if TOKENS[a] in n and
                      (a==TREE or n==names[a])]
        if not (sec.data_size==size and size!=ends[a]-a):
            raise AssertionError()
        negative[hex(a)] = dict(mode=mode,**raw(obj,sec))
        print("negative",hex(a),mode,size)
    print("totals",len(windows),*[sum(r[k] for r in windows.values()) for k in ("raw","fixed")],
          sum(ends[a]-a for a in LINKS),sum(map(len,LINKS.values())))
    return dict(target=SHA,slots=SLOTS,windows=windows,negative=negative,sites=incoming(img,ends))


if __name__=="__main__":
    if not (__debug__):
        raise AssertionError()
    result = json.dumps(measure(Path(sys.argv[1])),sort_keys=True,indent=2)+"\n"
    path = HERE/"records.json"
    if sys.argv[2:]==["--write"]:
        path.write_text(result)
    else:
        if not (path.read_text()==result):
            raise AssertionError()
