"""Disjoint witness tests before reveal, field/byte challenges after reveal."""
import struct

from predict import View, check, unique_got, growth, projections, formatter, PC, one, link


def equal(a, b):
    if a != b:
        raise ValueError((str(a)[:130], str(b)[:130]))


def reject(test, label):
    try:
        test()
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError("undetected " + label)


def flips(source,target,bits):
    equal(source,target)
    value = bytearray(source)
    for i in range(len(value)):
        for shift in range(bits):
            value[i] ^= 1 << shift
            reject(lambda: equal(value,target),"mutation")
            value[i] ^= 1 << shift
    return len(value)*bits



def challenge(objects,result):
    v = View(0xaa,objects)
    equal(v.omit,result["omitted"])
    for sec,address,n in v.omit:
        for delta in (0,n-1):
            reject(lambda:v.at(int(address,16)+delta,1,sec),"read inside holdout")
    cand,rt = result["candidates"],result["runtime"]
    routes = result["routes"]
    project = lambda: projections(v,objects,cand,rt)
    grow = lambda: growth(v,objects,cand,rt)
    equal(project()[1],routes)
    equal(grow()[1],result["growth"])
    witnesses = []
    def damage(pc,off,callback):
        i=pc+off-v.base[".text"]
        v.parts[".text"][i] ^= 1
        reject(callback,"witness at "+hex(pc+off))
        v.parts[".text"][i] ^= 1
        witnesses.append([pc,off])
    for roots in routes["scans"].values():
        for pc,off in roots:
            damage(pc,off,project)
    for pc in routes["entries"].values():
        for at in (71,169):
            damage(pc,at,project)
    for pc in routes["selected"].values():
        damage(pc,67,project)
    damage(routes["pairs"][1],550,project)
    for at in (21,71):
        damage(routes["discard"],at,project)
    for pc in (PC["grow"]-112,PC["grow"]+112):
        for at in (54,96):
            damage(pc,at,grow)
    # Remove each member of the actual adapter. Each test must eliminate
    # the unique table even though write_fmt has many matching bodies.
    adapter = result["marker"]["table"]
    for i in (24,32,40):
        saved = v.dyn.pop(adapter+i)
        reject(lambda:formatter(v,objects,cand),"missing adapter method")
        v.dyn[adapter+i]=saved
    equal(project()[1],routes)
    equal(grow()[1],result["growth"])
    # The direct-call audit in prediction.json deliberately omits MOVs.
    # Include them here so the Storage dependency through the GOT is visible.
    slot = unique_got(v,v.marker_owner)
    users = v.rip_users({slot})[slot]
    equal(len(users),12)
    check(all(op=="mov" for _,_,op in users) and {0x26985d0,0x2698760,0x2698b20,0x3d48180,
          0x3d48330,0x3d484f0,0x422eac0} <= {pc for pc,site,_ in users},"archive marker users")
    return dict(forbidden_endpoints=len(v.omit)*2,damaged_outside_fields=witnesses,
                removed_table_members=3,marker_formatter=v.marker_owner,
                marker_formatter_slot=slot,marker_formatter_loads=users)


def alternatives(plan,result,objects,code):
    chosen = [f["to"] for f in plan["fields"]]
    role = plan["key"]
    cand = result["candidates"]
    replacements = {}
    if role in ("dirs","files"):
        replacements[530] = cand["amortize"]
        replacements[795] = cand["inner_drop"]
    if role=="grow":
        replacements[54] = cand["grow_finish"]
    if role=="marker":
        replacements[665] = replacements[763] = cand["unsigned"]
        replacements.update(result["marker"]["group"]["options"])
        for group in result["marker"]["merged"].values():
            for (off,_),options in zip(group["members"],group["options"],strict=True):
                replacements[off] = options
    wrong = {}
    for j,f in enumerate(plan["fields"]):
        alt = {chosen[j]-1,chosen[j]+1}
        alt.update(replacements.get(f["offset"],[]))
        alt.discard(chosen[j])
        for value in alt:
            changed = chosen[:]
            changed[j] = value
            other,_ = link(plan["start"],objects[role],changed)
            reject(lambda: equal(other,code),"wrong relocation")
        wrong[f["offset"]] = len(alt)
    if role in ("dirs","files"):
        swapped = "files" if role=="dirs" else "dirs"
        alternate,_ = link(plan["start"],objects[swapped],chosen)
        equal([j for j,(a,b) in enumerate(zip(alternate,code,strict=True)) if a!=b],[104,105,464,465])
    return dict(code_bit_flips=flips(bytes.fromhex(plan["placed"]),code,8),
                rejected_field_options=wrong,wrong_fields=sum(wrong.values()))

