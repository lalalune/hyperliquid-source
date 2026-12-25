"""Disjoint witness tests before reveal, field/byte challenges after reveal."""
import struct

from predict import View, check, name, operand, unique_got


def equal(a, b):
    if a != b:
        raise ValueError((str(a)[:130], str(b)[:130]))


def reject(test, label):
    try:
        test()
    except (ValueError, AssertionError, SystemExit):
        return
    raise ValueError("undetected " + label)


def challenge(objects, result):
    v = View(0xaa,objects)
    equal(result["omitted"],v.omit)
    for sec,addr,n in v.omit:
        for delta in (0,n-1):
            reject(lambda: v.at(int(addr,16)+delta,1,sec), "read inside holdout")
    cand = result["candidates"]
    values = {operand(v,0x16297b2,2), *(unique_got(v,q) for q in cand["date"])}
    for k in (229,378,386,513,521):
        for a in v.literal(bytes.fromhex(objects["name"]["data"][str(k)])):
            if k == 229:
                values.update(range(a-10,a+1))
            elif a % 16 == 0:
                values.add(a)
    rip = v.rip_users(values)

    def draw():
        return name(v,objects,cand,result["runtime"],rip)
    equal(draw()[1],result["name"])
    mutations = {}
    for role,fields in (("draw",[o for o,*_ in objects["draw"]["fields"]]),
                        ("getter",[5,24,50,57,69,75])):
        pc = result["name"][role]
        for off in fields:
            i = pc+off-v.base[".text"]
            v.parts[".text"][i] ^= 1
            reject(draw,role+" witness")
            v.parts[".text"][i] ^= 1
        mutations[role] = fields
    equal(draw()[1],result["name"])
    return dict(forbidden_endpoints=len(v.omit)*2, witness_low_bit_rejected=mutations)


def flips(source,target,bits):
    equal(source,target)
    value = bytearray(source)
    for i in range(len(value)):
        for shift in range(bits):
            value[i] ^= 1 << shift
            reject(lambda: equal(value,target),"mutation")
            value[i] ^= 1 << shift
    return len(value)*bits


def alternatives(plan, result, compiler, pred, code, compare, all_fields, residual):
    key = plan["key"]
    # For the partially placed Command compare the known bytes to an image
    # with the unresolved field still zero. Also test its independent mask.
    masked = bytearray(code)
    for row in residual:
        i = row["offset"]
        masked[i:i+4] = bytes(4)
    stats = dict(code_bit_flips=flips(pred,masked,8), resolved_field_shifts=0,
                 invalid_tls_changes=0)
    for f,r in zip(plan["fields"], all_fields, strict=True):
        i = f["offset"]
        if f["to"] is None:
            continue
        for delta in (-1,1):
            b = bytearray(pred)
            struct.pack_into("<i",b,i,f["word"]+delta)
            check(not compare(b, code, residual)["relocation_qualified"],"shifted prediction passed")
            stats["resolved_field_shifts"] += 1
        if f["kind"] == 23:
            reject(lambda: compare(compiler, code, [dict(r,tls_offset=r["tls_offset"]+8)]), "wrong TLS slot")
            b = bytearray(compiler)
            b[i-1] ^= 1
            reject(lambda: compare(b, code, [r]), "wrong TLS opcode")
            stats["invalid_tls_changes"] += 2
    if key == "command":
        equal([f["offset"] for f in residual],[580])
        choices = {}
        for pc in result["command"]["wrapper_candidates"]:
            b = bytearray(pred)
            struct.pack_into("<i",b,580,pc-plan["start"]-584)
            choices[hex(pc)] = compare(b,code,[])["raw_equal_bytes"]
        equal([pc for pc,n in choices.items() if n == len(code)],["0x1539990"])
        stats["wrapper_reveal_only"] = choices
        stats["masked_command_bit_flips"] = 32
        check(not compare(pred,code,[])["relocation_qualified"],"unjustified unmasking")
        for shift in range(32):
            b = bytearray(pred)
            b[580+shift//8] ^= 1 << (shift%8)
            check(compare(b,code,residual)["relocation_qualified"],"residual mask broken")
    else:
        equal(residual,[])
    return stats
