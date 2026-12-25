"""Infer the range task from the constructor, disjoint functions and Rust symbols."""
from collections import defaultdict
from importlib.util import spec_from_file_location, module_from_spec
from struct import iter_unpack, unpack_from

from held import HERE, ITEMS, OTHER, PC, SIZE, SLOTS, TABLE, Hidden, rows
from project import check, encode, field, load, only, raw, sha, u
from place import Graph, dynamic, emit, prepare, resolve
from extract import ROLES
import frames


def imported(name, source):
    spec = spec_from_file_location(name, source)
    result = module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


dep = imported("range_edges", ITEMS/"RE-009-i3910-indirect-dep/verify.py")


class View(dep.Image):
    """Reuse the earlier CFG and reaching-definition checker over a supplied image."""
    def __init__(self, image):
        self.elf = image
        self.names = [n for n, _, _ in image._symtab(".dynsym", ".dynstr")]
        self.reloc = {}
        for name in (".rela.dyn", ".rela.plt"):
            s = image.secs[name]
            data = image.data[s["offset"]:s["offset"]+s["size"]]
            for at, info, add in iter_unpack("<QQq", data):
                if isinstance(image, Hidden) and at in SLOTS:
                    continue
                check(at not in self.reloc, "dynamic relocation")
                self.reloc[at] = (info & 0xffffffff, self.names[info >> 32], add)


def constructor(view):
    spawn = 0x2b3daa0
    f = dep.Flow(view, spawn)
    copy = f.check(0x2b3dc53, "call")
    check(view.reloc[dep.rip(copy)] == (6,"memcpy",0), "task header copy")
    src, dst, size = (f.definition(copy.address, reg) for reg in ("rsi","rdi","rdx"))
    store = f.stack_writer(copy.address, 0x90)
    table = f.definition(store.address, "rsi")
    check(src.op_str == "rsi, [rsp + 0x80]" and size.op_str == "edx, 0x100" and
          dst.op_str == "rdi, r15" and store.op_str == "qword ptr [rsp + 0x90], rsi" and
          table.mnemonic == "lea" and dep.rip(table) == TABLE, "Vtable at task+16")
    origin = f.definition(copy.address, "r15")
    alloc = f.definition(origin.address, "rax")
    check(origin.op_str == "r15, rax" and alloc.mnemonic == "call" and
          f.definition(alloc.address, "rdi").op_str == "edi, 0x100" and
          dep.relative_code(view, dep.rip(alloc)) == 0x63577f0, "range task allocation")
    sites = []
    for call in f.sites:
        pc = call.address
        load, arg = f.definition(pc, "rax"), f.definition(pc, "rdi")
        check(call.mnemonic == "call" and call.op_str == "qword ptr [rax + 0x20]" and
              load.op_str == "rax, qword ptr [r15 + 0x10]" and arg.op_str == "rdi, r15" and
              f.dominates(copy.address, load.address) and f.dominates(copy.address, arg.address) and
              f.defs(load.address, "r15") == f.defs(arg.address, "r15") == {origin.address},
              "same allocated task receiver and method")
        sites.append([dep.line(i) for i in (load,arg,call)])
    check([i.address for i in f.sites] == [0x2b3dd2d, 0x2b3dd6a], "two local slow drops")
    tail = list(unpack_from("<3Q", view.read(".data.rel.ro", TABLE+56, 24)))
    check(tail == [120,32,48], "trailer, scheduler and identifier")
    methods = {name:dep.relative_code(view, TABLE+8*i) for i,name in enumerate(ROLES)
               if TABLE+8*i not in SLOTS}
    context = [table,store,alloc,origin,src,dst,size,copy]
    return methods, dict(factory=hex(spawn), table=hex(TABLE), offsets=tail, local_cleanup=sites,
                         definitions=[dep.line(i) for i in context],
                         visible_slots={k:hex(v) for k,v in methods.items()})


def roles(fn):
    return [sym for _,ty,_,sym in fn["fields"] if ty == 4]


def calls(view, methods, functions, model):
    addr = methods["poll"]
    ins = view.decode(addr)
    edges = [(j, i) for j,i in enumerate(ins) if i.mnemonic == "call" and i.imm_size == 4]
    bycount = defaultdict(list)
    for j,i in edges:
        bycount[i.operands[0].imm].append(j)
    stage = only((a for a,L in bycount.items() if len(L) == 6), "six stage calls")
    check([i.address+i.imm_offset-addr for j,i in edges if i.operands[0].imm == stage] ==
          [205,253,955,1169,1230,1652], "range stage locations")
    # The only stage call immediately followed by a call on the entire cell.
    pair = only((j for j in bycount[stage] if ins[j+1].op_str == "rdi, rbx" and
                 ins[j+2].mnemonic == "call" and ins[j+2].imm_size == 4), "complete after set_stage")
    complete = ins[pair+2].operands[0].imm
    check((stage,complete) == (PC["set_stage"],PC["complete"]), "disjoint inbound addresses")
    for name, group in (("structs",functions), ("archive",model)):
        direct = roles(group["poll"])
        put, done = (group[key]["symbols"][0] for key in ("set_stage", "complete"))
        check(direct.count(put) == 6 and direct.count(done) == 1 and direct[direct.index(done)-1] == put,
              "same call pattern in "+name)
    check(0x2698000 in bycount and [ins[j].address for j in bycount[0x2698000]] == [0x2b23327],
          "existing range scan edge")
    check(all(ins[j-1].op_str == ("rdi, r14" if i < 2 else "rdi, [rbx + 0x20]")
              for i,j in enumerate(bycount[stage])) and ins[bycount[stage][0]-4].op_str == "r14, [rbx + 0x20]",
          "stage receiver")
    trace = [[dep.line(q) for q in ins[j-4:j+1]] for j,i in edges]
    return dict(set_stage=stage, complete=complete), trace


def core_inputs(obj):
    tasks, archive = obj["tasks"], obj["archive"]
    g,m = tasks["functions"], archive["functions"]
    roots = {k:(m if k == "set_stage" else g)[k] for k in PC}
    point = load(OTHER/"tasks.json")
    check(tasks["descriptors"] == point["descriptors"], "same two runtime objects and constants")
    check(tasks["selection"]["tail"] == archive["table"]["tail"] == [120,32,48], "compiler offsets")
    check(all(g[k]["unit_sha256"] == point["functions"]["join"]["unit_sha256"]
              for k in g), "same library as point runtime witnesses")
    check(all(len(raw(roots[k])) == SIZE[k] for k in roots), "compiler section sizes")
    for key in ("schedule","dealloc","abort"):
        check(raw(g[key]) == raw(m[key]) and
              [r[:3] for r in g[key]["fields"]] == [r[:3] for r in m[key]["fields"]],
              "common task methods")
    return roots, point


def scan(elf, fn, lengths):
    # Even a miss is recorded. A tied match must be resolved by another edge.
    body = prepare(fn)
    n = len(body)
    candidates = []
    for pc in lengths[n]:
        code = bytearray(elf.body(pc,n))
        for k,*_ in fn["fields"]:
            code[k:k+4] = bytes(4)
        if code == body:
            candidates.append(pc)
    return candidates, dict(size=n, fdes_of_size=len(lengths[n]), candidates=list(map(hex,candidates)),
                            compiler_sha256=sha(raw(fn)))

def signed(elf,a,off,ty,add):
    v = unpack_from("<i",elf.body(a+off,4))[0]
    return v if ty == 22 else v-add if ty == 23 else a+off+v-add


def context(elf, symbols, descriptors):
    result = {}
    for sym, source in descriptors.items():
        a = symbols[sym]
        if "path" not in source:
            loc = elf._offset(".rodata",a)
            check(elf.data[loc:loc+len(raw(source))] == raw(source), "panic literal")
            result[sym] = dict(address=hex(a), literal=raw(source).hex())
        else:
            name = source["path"].split("/")[-1]
            path = "/src/runtime/task/"+name
            p = elf._offset(".data.rel.ro",a)
            n,line,col = unpack_from("<QII",elf.data,p+8)
            q = int(elf.slots[a],16)
            p = elf._offset(".rodata",q)
            actual = elf.data[p:p+n]
            check(actual.endswith(path.encode()) and source["path"].endswith(path) and
                  (line,col) == (source["line"],source["column"]), "Location")
            result[sym] = dict(address=hex(a), path_suffix=path, path_sha256=sha(actual), path_address=hex(q),
                               line=line,column=col)
    check(len(result) == 16 and sum("literal" in r for r in result.values()) == 8, "eight Location pairs")
    return result


def frames_plan(elf, roots):
    # Use the unmodified neighbouring-CIE algorithm with these four PCs.
    prior = frames.START
    try:
        frames.START = PC
        plans = frames.predict_frames(elf, {"functions":roots})
    finally:
        frames.START = prior
    for name, report in plans.items():
        fde = int(report["fde"],16)
        report["index"] = rows(elf, PC[name], fde, int(report["before"],16), int(report["after"],16))
        option = only(report["choices"], "one FDE and LSDA gap")
        report["lsda_raw"] = roots[name]["unwind"]["lsda"]
        check(option["lsda"] is not None, "LSDA attachment")
    return plans


def predict(obj, fill):
    roots, point = core_inputs(obj)
    elf = Hidden(fill)
    check(not SLOTS.intersection(elf.slots) and not set(PC.values()).intersection(elf.fdes), "held slots")
    view = View(elf)
    methods, factory = constructor(view)
    g = obj["tasks"]["functions"]
    m = obj["archive"]["functions"]
    linked, trace = calls(view,methods,g,m)
    lengths = defaultdict(list)
    for pc,r in elf.fdes.items():
        lengths[r["end"]-pc].append(pc)
    census, positions = {}, {}
    for group, fns in (("tasks",g),("archive",m),("point",point["functions"])):
        for key, fn in fns.items():
            if key == "poll":
                continue  # Different length and internal jump table. Only direct call order is used.
            which = group+"."+key
            candidates, census[which] = scan(elf,fn,lengths)
            if key in methods and (key != "output" or group == "tasks"):
                check(methods[key] in candidates, "table member "+key)
                positions[which] = methods[key]
            elif group == "point" or group == "archive" and key in ("cell","stage","core_stage"):
                positions[which] = only(candidates, "unique disjoint "+which)
    origins = {}
    witnesses = []
    def bind(sym,value,reason):
        check(origins.setdefault(sym,value) == value, "disagreeing binding "+sym)
        witnesses.append(dict(symbol=sym, value=hex(value), **reason))
    needed = {sym for fn in roots.values() for _,_,_,sym in fn["fields"]}
    for key,a in positions.items():
        group,role = key.split(".")
        fn = (point if group == "point" else obj[group])["functions"][role]
        if fn["symbols"][0] in needed:
            bind(fn["symbols"][0],a,dict(peer=key, proof="unique function"))
        for k,ty,add,sym in fn["fields"]:
            if sym in needed:
                bind(sym,signed(elf,a,k,ty,add),dict(peer=key, pc=hex(a), offset=k, kind=ty, addend=add))
    # The fresh worker models have distinct Rust types. Their direct-call patterns
    # agree across those types, but no worker body equality is assumed.
    for key,a in linked.items():
        bind(g[key]["symbols"][0],a,dict(peer="poll",pc=hex(methods["poll"]),proof="direct call pattern"))
    check(set(origins) == needed, "all compiler symbols accounted for")
    check(origins[g["cell"]["symbols"][0]] == positions["archive.cell"] and
          field(m["cell"],180) == m["core_stage"]["symbols"][0] and
          field(m["set_stage"],284) == m["stage"]["symbols"][0], "typed cleanup distinction")
    side = []
    def cross(key,fn,a,k,other):
        off,ty,add,sym = only((r for r in fn["fields"] if r[0] == k), "cross-reference")
        dest = signed(elf,a,off,ty,add)
        check(dest == other, "disjoint "+key)
        side.append(dict(peer=key, pc=hex(a), offset=k, symbol=sym, value=hex(dest)))
    cross("cell",m["cell"],positions["archive.cell"],180,positions["archive.core_stage"])
    cross("output",g["output"],methods["output"],208,positions["archive.stage"])
    cross("output",g["output"],methods["output"],110,origins[field(m["set_stage"],177)])
    for a,k in ((methods["poll"],909),(0x2b3daa0,737)):
        ins = only((i for i in view.decode(a) if i.address+i.imm_offset == a+k), "Cell call")
        check(ins.mnemonic == "call" and ins.imm_size == 4 and
              ins.operands[0].imm == positions["archive.cell"], "Cell cleanup")
        side.append(dict(pc=hex(a),offset=k,assembly=dep.line(ins)))
    check(positions["archive.stage"] != positions["archive.core_stage"], "Stage != CoreStage")
    descriptors = context(elf,origins,obj["tasks"]["descriptors"])
    roles_map = {g[k]["symbols"][0]:k for k in ("set_stage","cell","complete")}
    roles_map.update({field(m["set_stage"],k):v for k,v in ((163,"arc"),(177,"result"),(284,"stage"))})
    for sym in origins:
        if sym not in roles_map:
            roles_map[sym] = sym if sym in descriptors else resolve(sym)
    values = {roles_map[s]:v for s,v in origins.items()}
    check(len(values) == len(origins), "one symbol per role")
    got, fields, bodies = {}, {}, {}
    for key,fn in roots.items():
        placed = []
        for k,ty,add,sym in fn["fields"]:
            v,role = origins[sym],roles_map[sym]
            if ty == 9:
                elf._offset(".got",v)
                target = int(elf.slots[v],16)
                if role == "global_count":
                    elf._offset(".bss",target)
                else:
                    check(target in elf.fdes,"GOT destination "+role)
                got[role] = dict(slot=hex(v),target=hex(target))
            elif ty == 4 and role not in ("resume","set_stage","complete"):
                check(v in elf.fdes, "direct disjoint FDE")
            placed.append(dict(offset=k,kind=ty,addend=add,role=role,symbol=sym,destination=hex(v)))
        fields[key] = placed
        bodies[key] = emit(PC[key], prepare(fn), placed)
    check(values["destroy"] in elf.fdes, "context destructor")
    resume = values["resume"]
    p = elf._offset(".plt",resume)
    slot = resume+6+unpack_from("<i",elf.data,p+2)[0]
    check(elf.data[p:p+2] == b"\xff\x25" and dynamic(elf,".rela.plt",7,"_Unwind_Resume") == slot,
          "resume PLT/JUMP_SLOT")
    alternatives = {}
    for role,a in values.items():
        if role in descriptors:
            other = [values[b] for b,r in descriptors.items() if b != role and
                     r.get("path_suffix") == descriptors[role].get("path_suffix")]
        elif role in got:
            other = [v for r,v in values.items() if r in got and r != role]
        elif role in ("local_count","runtime_tls"):
            other = [values["local_count" if role == "runtime_tls" else "runtime_tls"]]
        else:
            other = [v for r,v in values.items() if r not in got and r not in descriptors and v>0 and r != role]
            other.extend([positions["archive.core_stage"],positions["point.complete"]])
        if not other:
            other = [v for r,v in values.items() if r in descriptors and r != role and
                     "path_suffix" in descriptors[r]]
        check(other and a not in other, "alternate links")
        alternatives[role] = list(map(hex,sorted(set(other))))
    plan = dict(node115_sha256=u.SHA256, compiler_sha256=sha(encode(obj)), constructor=factory, poll_calls=trace,
                selected={k:hex(a) for k,a in positions.items()}, disjoint=census, corroboration=side,
                operands=fields, witnesses=witnesses, descriptors=descriptors, got=got, resume_slot=hex(slot),
                bindings={k:hex(a) for k,a in values.items()}, alternatives=alternatives, frames=frames_plan(elf,roots),
                expected={k:sha(body) for k,body in bodies.items()})
    return bodies, plan
