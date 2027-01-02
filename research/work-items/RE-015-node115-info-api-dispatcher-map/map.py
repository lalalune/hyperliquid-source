"""Static map of the node 115 Info API request dispatcher future (poll 0x29738e0, drop 0x29ebca0).

extract: read the pinned binary and write inputs.json (raw bytes of the poll and drop bodies, the three
jump tables and the 16-byte heads of every referenced vtable after RELATIVE relocation).
analyse: derive arm -> constructor -> vtable -> await state -> destructor action from inputs.json only.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

import capstone

def _strict_object_pairs_267_0104(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError("duplicate JSON key: %r" % (key,))
        obj[key] = value
    return obj



HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
NODE_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
POLL = (0x29738E0, 0x2977559)
DROP = (0x29EBCA0, 0x29EBD83)
STATE_TABLE = 0x5FFF80   # poll resume table, indexed by the state byte at +0xb3
ARM_TABLE = 0x600060     # request variant table
DROP_TABLE = 0x600A70    # destructor table, indexed by the same state byte
NSTATES, NARMS = 56, 55
TAG = 0xB3
SLOT = 0xD0


def sections(data):
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    raw = [struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * shentsize) for i in range(shnum)]
    strtab = raw[shstrndx][4]
    out = []
    for r in raw:
        name = data[strtab + r[0]:data.index(b"\0", strtab + r[0])].decode()
        out.append({"name": name, "addr": r[3], "off": r[4], "size": r[5]})
    return out


def extract(path):
    data = Path(path).read_bytes()
    if hashlib.sha256(data).hexdigest() != NODE_SHA:
        raise SystemExit("binary digest mismatch")
    secs = sections(data)

    def rd(va, n):
        s = next(x for x in secs if x["addr"] and x["addr"] <= va < x["addr"] + x["size"])
        return data[s["off"] + va - s["addr"]:s["off"] + va - s["addr"] + n]
    rela = next(s for s in secs if s["name"] == ".rela.dyn")
    rel = {o: a for o, k, a in struct.iter_unpack("<QQq", data[rela["off"]:rela["off"] + rela["size"]]) if k & 0xFFFFFFFF == 8}
    inputs = {
        "poll": rd(POLL[0], POLL[1] - POLL[0]).hex(),
        "drop": rd(DROP[0], DROP[1] - DROP[0]).hex(),
        "state_table": rd(STATE_TABLE, 4 * NSTATES).hex(),
        "arm_table": rd(ARM_TABLE, 4 * NARMS).hex(),
        "drop_table": rd(DROP_TABLE, 4 * NSTATES).hex(),
    }
    vts = sorted({v for arm in arms_of(inputs) for v in arm["vtables"]})
    inputs["vtables"] = {hex(v): {"drop": hex(rel[v]), "size": struct.unpack("<Q", rd(v + 8, 8))[0],
                                  "align": struct.unpack("<Q", rd(v + 16, 8))[0], "poll": hex(rel[v + 24])}
                         for v in vts}
    return inputs


MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)


def insn_at(inputs, va):
    body = bytes.fromhex(inputs["poll"])
    off = va - POLL[0]
    return next(MD.disasm(body[off:off + 16], va))


def table(inputs, key, base, n):
    return [base + v for v in struct.unpack("<%di" % n, bytes.fromhex(inputs[key])[:4 * n])]


def rip_target(i):
    if "rip" not in i.op_str:
        return None
    disp = i.disp if hasattr(i, "disp") else 0
    for op in i.operands:
        if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
            return i.address + i.size + op.mem.disp
    return None


def arms_of(inputs):
    """Walk every path of each request arm (both sides of each conditional jump) until it enters a resume
    block. A resume block entry, or a jump into its first 0x16 bytes (past the reload of the boxed future and
    vtable from the state), names the await state. The vtable is the RIP-relative LEA stored to +0xd8."""
    MD.detail = True
    resume = table(inputs, "state_table", STATE_TABLE, NSTATES)
    starts = sorted(resume)
    rstate = dict((a, k) for k, a in enumerate(resume))

    def near(t):
        c = [r for r in starts if r <= t < r + 0x16]
        return rstate[c[-1]] if c else None
    out = []
    for k, start in enumerate(table(inputs, "arm_table", ARM_TABLE, NARMS)):
        calls, vts, states, seen, todo = set(), set(), set(), set(), [start]
        while todo:
            a = todo.pop()
            lea = None
            while a not in seen and POLL[0] <= a < POLL[1]:
                seen.add(a)
                if a in rstate and a != start:
                    states.add(rstate[a])
                    break
                i = insn_at(inputs, a)
                if i.mnemonic == "call" and i.op_str.startswith("0x"):
                    calls.add(int(i.op_str, 16))
                if i.mnemonic == "lea":
                    t = rip_target(i)
                    lea = t if t is not None and 0x6440000 <= t < 0x6460000 else None
                elif i.mnemonic == "mov" and i.op_str.startswith("qword ptr [rbx + 0xd8]") and lea is not None:
                    vts.add(lea)
                if i.mnemonic.startswith("j") and i.op_str.startswith("0x"):
                    t = int(i.op_str, 16)
                    s = near(t)
                    if s is not None:
                        states.add(s)
                    else:
                        todo.append(t)
                    if i.mnemonic == "jmp":
                        break
                elif i.mnemonic in ("ret", "jmp"):
                    break
                a = i.address + i.size
        out.append(dict(arm=k, entry=hex(start), calls=[hex(c) for c in sorted(calls)],
                        vtables=sorted(vts), states=sorted(states)))
    return out


def drop_actions(inputs):
    MD.detail = True
    body = bytes.fromhex(inputs["drop"])
    targets = table(inputs, "drop_table", DROP_TABLE, NSTATES)
    actions = {}
    for t in sorted(set(targets)):
        acts = []
        for i in MD.disasm(body[t - DROP[0]:], t):
            if i.mnemonic in ("call", "jmp") and i.op_str.startswith("0x"):
                acts.append(i.mnemonic + " " + i.op_str)
            elif i.mnemonic == "add" and i.op_str.startswith("rdi"):
                acts.append("self+" + i.op_str.split(",")[1].strip())
            elif i.mnemonic == "mov" and i.op_str.startswith(("byte ptr [rbx", "word ptr [rbx")):
                acts.append("clear " + i.op_str.split()[0] + " " + i.op_str.split("[")[1].split("]")[0].replace("rbx", "self"))
            elif i.mnemonic == "ret":
                acts.append("ret")
            if i.mnemonic in ("ret", "jmp"):
                break
        actions[t] = acts
    resume = table(inputs, "state_table", STATE_TABLE, NSTATES)
    out = []
    for k, t in enumerate(targets):
        a, first = resume[k], None
        for _ in range(12):
            i = insn_at(inputs, a)
            if i.mnemonic == "call":
                first = i.op_str
                break
            if i.mnemonic in ("jmp", "ret"):
                break
            a = i.address + i.size
        out.append({"state": k, "block": hex(t), "actions": actions[t], "resume": hex(resume[k]), "resume_call": first})
    return out


def analyse(inputs):
    arms = arms_of(inputs)
    for arm in arms:
        arm["vtables"] = [dict(vtable=hex(v), **inputs["vtables"][hex(v)]) for v in arm["vtables"]]
    return {"poll": [hex(x) for x in POLL], "drop": [hex(x) for x in DROP], "tag_offset": hex(TAG),
            "future_slot": hex(SLOT), "arms": arms, "drop_states": drop_actions(inputs)}


def summary(m):
    lines = []
    by_state = dict((s, a) for a in m["arms"] for s in a["states"])
    for d in m["drop_states"]:
        a = by_state.get(d["state"])
        src = "arm %d" % a["arm"] if a else "-"
        vt = a["vtables"][0] if a and a["vtables"] else None
        vts = "vt %s drop %s size %d poll %s" % (vt["vtable"], vt["drop"], vt["size"], vt["poll"]) if vt else ""
        lines.append("state %2d  %-22s %-24s %-58s %s" % (d["state"], src, d["resume_call"], " ; ".join(d["actions"]), vts))
    noawait = [a["arm"] for a in m["arms"] if not a["states"]]
    lines.append("arms that reach no await state: %s" % noawait)
    return "\n".join(lines)


def self_test(inputs, committed):
    """Each control changes one input and must change the derived map or fail its one-to-one check."""
    import copy
    rejected = 0

    def mutate_table(key, i, j):
        x = copy.deepcopy(inputs)
        raw = bytearray(bytes.fromhex(x[key]))
        raw[4 * i:4 * i + 4], raw[4 * j:4 * j + 4] = raw[4 * j:4 * j + 4], raw[4 * i:4 * i + 4]
        x[key] = raw.hex()
        return x

    def dup_arm(i, j):
        x = copy.deepcopy(inputs)
        raw = bytearray(bytes.fromhex(x["arm_table"]))
        delta = (ARM_TABLE + struct.unpack_from("<i", raw, 4 * j)[0]) - ARM_TABLE
        struct.pack_into("<i", raw, 4 * i, delta)
        x["arm_table"] = raw.hex()
        return x

    def vt_size(v, n):
        x = copy.deepcopy(inputs)
        x["vtables"][v]["size"] = n
        return x

    def poll_byte(va, b):
        x = copy.deepcopy(inputs)
        raw = bytearray(bytes.fromhex(x["poll"]))
        raw[va - POLL[0]] = b
        x["poll"] = raw.hex()
        return x
    controls = [
        ("destructor table entries of states 4 and 16 swapped", mutate_table("drop_table", 4, 16)),
        ("destructor table entries of states 3 and 15 swapped", mutate_table("drop_table", 3, 15)),
        ("resume table entries of states 7 and 34 swapped", mutate_table("state_table", 7, 34)),
        ("arm 2 points at arm 1", dup_arm(2, 1)),
        ("vtable 0x6443030 size 112 -> 120", vt_size("0x6443030", 120)),
        ("arm 1 stores its vtable to +0xe0 instead of +0xd8", poll_byte(0x2976205, 0xE0)),
    ]
    for name, x in controls:
        try:
            m = analyse(x)
            states = [s for a in m["arms"] for s in a["states"]]
            ok = m == committed and len(states) == len(set(states))
        except Exception:
            ok = False
        if ok:
            raise SystemExit("FAIL: control accepted: " + name)
        print("control rejected:", name)
        rejected += 1
    print("%d negative controls rejected" % rejected)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--extract", action="store_true", help="re-read the pinned binary and compare with inputs.json")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--self-test", action="store_true", help="also run the negative controls")
    args = ap.parse_args()
    if args.extract:
        fresh = extract(NODE)
        if args.write:
            (HERE / "inputs.json").write_text(json.dumps(fresh, indent=1, sort_keys=True) + "\n")
        elif fresh != json.loads((HERE / "inputs.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104):
            raise SystemExit("FAIL: inputs.json differs from the binary")
        print("inputs.json equals bytes read from", NODE.relative_to(ROOT))
    inputs = json.loads((HERE / "inputs.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104)
    m = analyse(inputs)
    if args.write:
        (HERE / "dispatcher-map.json").write_text(json.dumps(m, indent=1) + "\n")
    elif m != json.loads((HERE / "dispatcher-map.json").read_text(), object_pairs_hook=_strict_object_pairs_267_0104):
        raise SystemExit("FAIL: dispatcher-map.json differs from the analysis of inputs.json")
    print(summary(m))
    if args.self_test:
        self_test(inputs, m)
    states = [s for a in m["arms"] for s in a["states"]]
    if len(states) != len(set(states)) or any(len(a["vtables"]) > 1 for a in m["arms"]):
        raise SystemExit("FAIL: an await state or a vtable is shared between arms")
    print("PASS: %d arms, %d await states each reached by one arm, %d destructor states" %
          (len(m["arms"]), len(states), len(m["drop_states"])))


if __name__ == "__main__":
    sys.exit(main())
