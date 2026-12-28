"""Five-body holdout. Input consists of compiler sections and the disjoint image view."""
from collections import Counter
import json
from pathlib import Path
import struct
import sys

from outside import DIGEST, TARGET, SUBJECTS, STARTS, WORK, View, at_target, call_sites
from outside import check, instructions, one, sha, word

PC = {key: pc for pc, key in SUBJECTS.items()}
RUNTIME = {
    "free": ("RE-002-node115-jemalloc-source-link", 84307, 165),
    "malloc": ("RE-002-node115-jemalloc-source-link", 50066, 194),
    "cleanup": ("RE-002-node115-sysroot-call-link", 3181, 20),
    "personality": ("RE-002-node115-std-vtable-link", 4788, 1439),
}


def operand(v, pc, off):
    return at_target(v.at(pc+off, 4), pc+off, 0)


def refs(v, pc, obj):
    return {o: word(v.at(pc+o, 4)) if k == 23 else operand(v,pc,o) for o,_,k,_ in obj["fields"]}


def direct(v, pc):
    return [operand(v, pc, i.address+i.size-4-pc) for i in v.code(pc)
            if i.size == 5 and i.bytes[0] in (232, 233) and i.mnemonic in ("jmp", "call")]


def unique_got(v, pc):
    return one(a for a, dest in v.dyn.items() if dest == pc and a in v.got)


def runtime(v):
    out = {}
    text = v.parts[".text"]
    for key, (folder, off, n) in RUNTIME.items():
        data = (WORK/folder/"linked-code.bin").read_bytes()[off:off+n]
        start = text.index(data)
        pc = start+v.base[".text"]
        check(len(data) == n and text.find(data, start+1) < 0 and v.sizes[pc] == n, "runtime shape")
        slot = one(a for a,d in v.dyn.items() if d == pc)
        check((key == "personality") == (slot not in v.got), "runtime cell")
        out[key] = slot
    out["resume"] = one(v.plt)
    for name in ("strlen","close"):
        out[name] = one(a for a, label in v.imports.items() if label == name and a in v.got)
    return out


def match(v, obj):
    return v.matches(bytes.fromhex(obj["body"]), [o for o,*_ in obj["fields"]])


def location(v, source):
    path, line, col = source
    return one(v.locations(path.encode(), line, col))


def fmt(v, text):
    # Rust emits each of these compact descriptors in .rodata.str1.1.
    # Reject suffixes already inside another live compact format.
    occurrences = v.literal(bytes.fromhex(text))
    return one(a for a in occurrences if v.at(a-1,1,".rodata") == b"\0"), occurrences


def paths(v, obj, cand, rt, users):
    p = obj["paths"]
    source = p["data"]
    collect, render, fold, filt = [one(cand[k]) for k in ("collect","render","fold","filter")]
    numbers = refs(v, collect, obj["collect"])
    check(numbers[141] == numbers[396] == filt and refs(v, render, obj["render"])[151] == fold,
          "paired collection callbacks")
    pop = one({numbers[i] for i in (71,327,525,567,663)})
    tree = one(pc for pc in cand["tree"] if refs(v,pc,obj["tree"]) == {98:pop,122:rt["free"],135:pop})
    display = refs(v,fold,obj["fold"])[135]
    check(display in cand["display"] and obj["fold"]["fields"][2][1] == p["fields"][0][1], "suffix formatter")
    prefix, hits = fmt(v, source["99"])
    longer = one(a for a in hits if a != prefix)-4
    check(v.at(longer, 8, ".rodata") == b"\x03://\xc0\x01/\0" and users[longer], "other slash program")
    assertion = one(v.literal(bytes.fromhex(source["416"])))
    locs = u_locations(v)
    loc = one(a for a in locs if not users[a])
    check(len(locs) == 18 and users[loc-24] and users[loc+24] and
          {x[0] for x in users[loc-24]} == {v.ordered[v.ordered.index(PC["paths"]+656)-1]} and
          {x[0] for x in users[loc+24]} == {PC["paths"]+656}, "location order")
    check(locs[loc] == (431,9), "location check after elimination")
    result = [display,prefix,rt["format_inner"],collect,render,rt["free"],assertion,loc,rt["panic"],rt["sort"],
              rt["free"],rt["free"],rt["resume"],tree,rt["resume"],rt["cleanup"]]
    return result, dict(collection=[collect,filt,render,fold], iterator=pop, display=display, prefix_hits=hits,
                        other_literal=users[longer], locations=[[a,*locs[a],users[a]] for a in sorted(locs)])


def u_locations(v):
    # The adjacent u.rs functions have records in this same path's pool.
    path = b"base/src/u.rs"
    ptr = one(v.literal(path))
    out = {}
    for a, d in v.dyn.items():
        if d == ptr:
            zero, length, line, column = struct.unpack("<QQII", v.at(a,24,".data.rel.ro"))
            if zero == 0 and length == len(path):
                out[a] = (line,column)
    return out


def errors(v, obj, cand, rt, users):
    # The Output reader directly constructs a String message and calls a
    # separate diagnostic builder that forwards to the hidden format_err.
    outer = 0x1536720
    calls = direct(v,outer)
    fmt_call = one(pc for pc in calls if pc in v.sizes and PC["format_err"] in direct(v,pc))
    msg = one(set(calls) & set(cand["message"]))
    triples = [list(refs(v,pc,obj["format_err"]).values()) for pc in cand["format_err"]]
    triple = one({tuple(r) for r in triples if r[1] == msg})
    check(triple[0] == rt["format_inner"] and triple[2] in cand["borrowed"] and
          triples.count(list(triple)) == 2 and {msg,triple[2]} <= set(direct(v,0x150d640)),
          "borrowed/owned error pair")
    peers = [refs(v,pc,obj["message"]) for pc in cand["message"]]
    trace = one({r[26] for r in peers})
    capture = v.dyn[trace]
    # This independent sysroot packet has the complete 412-byte capture
    # rather than the 306-byte specialization in the new error link.
    caplog = WORK/"RE-001-node115-utils-two-word-fastpath/backtrace-dispatch/offline.log"
    check(trace == unique_got(v,capture) and v.sizes[capture] == 412 and
          f"{capture:#x} linked 412 {sha(v.at(capture,412))}" in caplog.read_text(encoding="utf-8").splitlines(),
          "separate backtrace source")
    check(len(peers) == 5 and all((r[98],r[106]) == (rt["free"],rt["resume"]) for r in peers), "message peers")
    # Verify that the compiler's local 167-byte constructors are single
    # direct-use bodies and none has an address-taken dynamic relocation.
    constructors = cand["construct"]
    check(len(constructors) == 8 and all(r[66] in constructors for r in peers) and
          not set(constructors).intersection(v.dyn.values()), "constructor family")
    links = {}
    for pc in constructors:
        owners = users[pc]
        check(len(owners) <= 1, "nonlocal constructor")
        if owners:
            owner, site = owners[0]
            check(v.at(site,1) == b"\xe8", "constructor noncall")
            links[pc] = [owner, site]
    check(len(links) == 7, "constructor usage count")
    constructor = one(set(constructors)-set(links))
    check(all(links[r[66]] == [pc,pc+65] for r,pc in zip(peers,cand["message"],strict=True)),
          "visible constructor edge")
    # Independent incoming edges select the hidden String message as
    # the missing member of the same pair, alongside a visible &str.
    examples = [r for r in triples if r[1] == PC["message"]]
    borrowed = one({r[2] for r in examples})
    check(len(examples) == 4 and borrowed in cand["borrowed"] and
          refs(v,borrowed,obj["borrowed"])[23] == trace, "String pair")
    return list(triple), [trace,constructor,rt["free"],rt["resume"]], dict(
        output=outer, builder=fmt_call, paired=triples, constructors=links, winner=constructor,
        trace=trace, trace_function=capture, trace_size=v.sizes[capture], distinct_probe_size=len(obj["trace"]["body"])//2)


def command(v,obj,cand,rt,users):
    # Resolve the low-level vector and map calls from the one other
    # Command specialization, with shape and Location checks.
    peer = one(cand["command"])
    links = refs(v,peer,obj["command"])
    command = obj["command"]
    check(links[168] == links[501] and links[168] in cand["env"] and links[250] in cand["vec"],
          "peer map and vector")
    loc = location(v,command["data"]["403"])
    choices = {pc:refs(v,pc,obj["boxed"])[8] for pc in cand["boxed"]}
    possible = [pc for pc,val in choices.items() if val == links[250]]
    check(len(possible) == 5 and links[580] in possible, "box ambiguity")
    # Test the section-order hypothesis across all disjoint pairs.
    controls = []
    for wrapper,vector in choices.items():
        callers = {pc for pc,_ in users[wrapper]} & {pc for pc,_ in users[vector]}
        for outer in sorted(callers):
            between = [p for p,vec in choices.items() if vec == vector and min(outer,vec) < p < max(outer,vec)]
            controls.append([outer,vector,wrapper,between])
    negatives = [row for row in controls if len(row[3]) == 1 and row[3][0] != row[2]]
    check(len(negatives) == 3, "unsupported locality law")
    standalone = {168:links[168],501:links[168],250:links[250],403:loc,416:rt["slice_fail"]}
    names = {"_rjem_sdallocx":"free", "close":"close", "strlen":"strlen", "_Unwind_Resume":"resume",
             "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup":"cleanup"}
    slots = []
    for off,name,kind,_ in command["fields"]:
        if off == 580:
            slots.append(None)
            continue
        actual = standalone[off] if off in standalone else rt[names[name]]
        check(links[off] == actual, "command peer consistency")
        slots.append(actual)
    return slots,dict(peer=peer, peer_fields=links, wrapper_candidates=possible, same_normal_drain=choices,
                      locality_tests=controls, locality_failures=negatives)


def tls(v, obj, draw, data, rt):
    # Compiler symbol identity across two separate links is checked by objects.py.
    # Independent witness one is an entire draw with the same three relocations.
    name = obj["name"]
    same = [data[8]-8,data[31],data[199]]
    off = one(set(same))
    key,size,alignment = name["STT_TLS"]
    check(key == obj["draw"]["STT_TLS"][0] and "THREAD_RNG_KEY" in key and size == 16 and alignment == 8,
          "TLS definition")
    segment = v.tls
    check(segment["p_memsz"] % segment["p_align"] == 0 and
          -segment["p_memsz"]+segment["p_filesz"] <= off <= -size and off % alignment == 0,
          "TLS outside zero-fill")
    # Witness two is a separate getter using fs:0. Its offset must feed the
    # same initializer, and its failure branch must pass the same Location.
    getter = 0x5bb9730
    code = v.at(getter,v.sizes[getter])
    check(len(code) == 81 and code[1:5] == b"\x64\x80\x3c\x25" and code[9] == 1 and
          code[12:24] == bytes.fromhex("64488b042500000000488d80") and
          code[38:50] == bytes.fromhex("64488b042500000000488db8"), "getter operands")
    check([word(code,i)-adj for i,adj in ((5,8),(24,0),(50,0))] == same and
          operand(v,getter,57) == data[206] and operand(v,getter,69) == data[222] and
          operand(v,getter,75) == data[228], "getter disagreement")
    path,line,column = name["data"]["833"]
    locations = sorted(v.locations(path.encode(),line,column))
    check(data[78] in v.bss and data[78]%8 == 0 and
          data[173] == data[251] == rt["rc"] and data[222] in locations and
          (data[259],data[265]) == (rt["resume"],rt["cleanup"]), "TLS cleanup")
    return off, dict(slot=off, draw=draw, getter=getter, zero_fill=[segment["p_filesz"],segment["p_memsz"]],
                     symbol=key, counter=data[78], draws=data, panic_locations=locations)


def name(v,obj,cand,rt,rip):
    draw = one(cand["draw"])
    data = refs(v,draw,obj["draw"])
    check(data[206] == one(cand["init"]), "RNG initializer")
    off, evidence = tls(v,obj,draw,data,rt)
    name_obj = obj["name"]
    fmt_ptr, options = fmt(v, name_obj["data"]["229"])
    check(len(options) == 3 and rip[fmt_ptr], "missing compact format")
    # The remaining two byte matches are suffixes of other compact programs.
    for start in options:
        if start == fmt_ptr:
            continue
        check(any(rip.get(start-n-1) and v.at(start-n-1,1,".rodata") == bytes([n]) for n in range(1,10)),
              "format suffix")
    cases = [[a for a in v.literal(bytes.fromhex(name_obj["data"][str(i)])) if a%16==0]
             for i in (378,386,513,521)]
    second,third,fourth = [one(xs) for xs in cases[1:]]
    users = lambda a: {pc for pc,site,op in rip[a] if op == "movdqa"}
    helper = one(users(second) & users(third) & users(fourth))
    first = one(a for a in cases[0] if helper in users(a))
    masks = [first,second,third,fourth]
    at = [one(site for pc,site,op in rip[a] if pc==helper and op=="movdqa") for a in masks]
    check([site-at[0] for site in at] == [0,8,132,140], "independent replacement loads")
    # Local::now calls Utc::now through this independent edge.
    call = 0x16297b2
    clock = operand(v,call,2)
    check(v.at(call,2) == b"\xff\x15" and v.sizes[v.dyn[clock]] == 261, "UTC source")
    clock_users = {pc for pc,site,op in rip[clock] if op == "call"}
    callbacks = [unique_got(v,q) for q in cand["date"]]
    common = {k:sorted({pc for pc,site,op in rip[k] if op=="mov"} & clock_users) for k in callbacks}
    date = one(k for k in common if common[k])
    check(len(callbacks) == 2 and len(common[date]) == 3 and
          [data[127]+8,data[127]+16,data[127]+24,data[127]+32,data[127]+40] ==
          [data[138],clock,date,data[173],data[228]], "external time formatter and slot sequence")
    binding = [off,off,data[78],data[127],data[138],clock,date,rt["u32"],fmt_ptr,
               rt["format_inner"],rt["handle"],rt["malloc"],*masks,rt["free"],rt["rc"],
               off,data[206],data[222],data[228],rt["free"],rt["rc"],rt["resume"],rt["cleanup"]]
    evidence.update(clock=clock, callbacks=common, literals=options, masks=cases, replacement=helper,
                    replacement_loads=at, fmt_users=rip[fmt_ptr])
    return binding,evidence


def frame(v,rt,pc,obj):
    layout = v.layout[pc]
    sites = call_sites(bytes.fromhex(obj["lsda"]), instructions(bytes.fromhex(obj["body"]), 0))
    f, cie = layout["frame"], layout["cie"]
    cf = bytearray.fromhex(obj["cie"])
    if obj["lsda"]:
        check(cf[19:23] == bytes(4), "personality")
        struct.pack_into("<i", cf, 19, rt["personality"]-cie-19)
    check(v.at(cie,len(cf),".eh_frame") == cf, "external CIE")
    ff = bytearray.fromhex(obj["fde"])
    check(ff[8:12] == bytes(4) and word(ff,12) == len(obj["body"])//2, "function extent")
    length = layout["frame_size"]
    check(len(ff)-4 <= length <= len(ff)+4 and not any(ff[length:]), "nontrivial CFI padding")
    ff = (ff+bytes(4))[:length]
    struct.pack_into("<IIi", ff,0,length-4,f+4-cie,pc-f-8)
    if obj["lsda"]:
        check(ff[16:21] == b"\x04"+bytes(4), "LSDA pointer")
        # Test the left edge first. Keep all aligned fits, without claiming
        # a unique answer where neighboring tables don't close the gap.
        struct.pack_into("<i",ff,17,layout["lsda_options"][0]-f-17)
    base = v.base[".eh_frame_hdr"]
    return dict(**layout, search_hex=struct.pack("<ii",pc-base,f-base).hex(), fde_hex=ff.hex(),
                lsda_hex=obj["lsda"], cie_hex=cf.hex(), call_sites=sites)


def link(pc,obj,addresses):
    b = bytearray.fromhex(obj["body"])
    fields = []
    for (o,n,k,a),dest in zip(obj["fields"], addresses, strict=True):
        check(b[o:o+4] == bytes(4), "nonzero field")
        if dest is None:
            check(pc == PC["command"] and o == 580, "unexpected open field")
        else:
            value = dest+a if k == 23 else dest+a-pc-o
            struct.pack_into("<i", b, o, value)
        fields.append(dict(offset=o,kind=k,addend=a,name=n,to=dest,word=word(b,o)))
    return bytes(b),fields


def predict(v,obj):
    cand = {k:match(v,x) for k,x in obj.items() if k != "paths5"}
    rt = runtime(v)
    for key in ("format_inner","u32","rc","handle","panic","sort","slice_fail"):
        rt[key] = unique_got(v,one(cand[key]))
    boxed = cand["boxed"]
    callers = set(STARTS) | set(cand["construct"]) | set(boxed) | set(u_locations(v))
    callers.update(refs(v,pc,obj["boxed"])[8] for pc in boxed)
    ptr = unique_got(v,PC["paths"])
    callers.add(ptr)
    callers.add(one(a for a in v.literal(bytes.fromhex(obj["paths"]["data"]["99"]))
                    if v.at(a-1,1,".rodata") != b"\0")-4)
    callers.add(unique_got(v,PC["name"]))
    users = v.incoming(callers)
    rip = {operand(v,0x16297b2,2), *(unique_got(v,q) for q in cand["date"])}
    for k in (229,378,386,513,521):
        for a in v.literal(bytes.fromhex(obj["name"]["data"][str(k)])):
            if k == 229:
                rip.update(range(a-10,a+1))
            elif a%16==0:
                rip.add(a)
    rip = v.rip_users(rip)
    paths_args, path_evidence = paths(v,obj,cand,rt,users)
    fmt_args, msg_args, error_evidence = errors(v,obj,cand,rt,users)
    command_args, command_evidence = command(v,obj,cand,rt,users)
    name_args, name_evidence = name(v,obj,cand,rt,rip)
    addresses = dict(paths=paths_args,format_err=fmt_args,message=msg_args,
                     command=command_args,name=name_args)
    records = {}
    for pc,key in SUBJECTS.items():
        body, fields = link(pc,obj[key],addresses[key])
        records[hex(pc)] = dict(key=key, start=pc, placed=body.hex(), fields=fields, sha256=sha(body),
                                metadata=frame(v,rt,pc,obj[key]))
    sites = {k:users[unique_got(v,pc) if k in ("paths","name") else pc] for pc,k in SUBJECTS.items()}
    check([len(sites[k]) for k in ("paths","name","command","format_err","message")] == [7,9,6,5,19],
          "caller counts")
    return dict(target=DIGEST, omitted=v.omit, plans=records, runtime=rt, candidates=cand, name=name_evidence,
                paths=path_evidence, command=command_evidence, errors=error_evidence, callers=sites)


def run(obj):
    check(sha(TARGET.read_bytes()) == DIGEST, "wrong node digest")
    result = None
    for fill in (0x55,0xcc):
        view = View(fill,obj)
        current = predict(view,obj)
        check(result is None or result == current, "redaction changed prediction")
        result = current
        del view
    return result


if __name__ == "__main__":
    obj = json.loads(Path(sys.argv[1]).read_bytes())
    result = run(obj)
    print("PASS two simultaneous redactions", result["target"])
    for k, p in result["plans"].items():
        print(k,p["key"],len(p["placed"])//2,p["sha256"],"open",[f["offset"] for f in p["fields"] if f["to"] is None])
    Path(sys.argv[2]).write_text(json.dumps(result,indent=2)+"\n", encoding="utf-8")
