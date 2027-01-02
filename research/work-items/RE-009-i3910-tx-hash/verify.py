"""RE-009 #3910. Follow the five uninitialized archive transaction caches statically."""
import argparse
import json
from pathlib import Path
import struct
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from model import HERE, one, require, sha
from source import source

WORK = Path("research/work-items")
sys.path.insert(0, str(WORK/"RE-009-i3910-archive-tx-placement"))
from check import SHA, addresses
from visitor import data, read, rows, secs

ROOT, PEER, TABLE = 0x5adfc70, 0x22da790, 0x93c73c
ONCE, ABSORB, SQUEEZE, UINT = 0x5c87d50, 0x633a380, 0x633a460, 0x144f4e0
HASH = (0x14326a0, 0x4e2c7a0, 0x59fb820, 0x59fad40, 0x59fb2b0)
LENGTH = (0x1432a30, 0x14301f0, 0x142dc20, 0x142b800, 0x1428d10)
ENCODE = (0x14323d0, 0x142faa0, 0x142d420, 0x142aee0, 0x1428460)
DYNAMIC, _ = addresses(data, secs)
FDE = {r["start"]: r["fde"] for r in rows}
CS = Cs(CS_ARCH_X86, CS_MODE_64)
CS.detail = True


def number(data, offset=0):
    return struct.unpack_from("<i", data, offset)[0]


def extent(a):
    p = FDE[a]
    hdr = read(p, 16)
    require(p+8+number(hdr, 8) == a, "FDE start")
    return number(hdr, 12)


def relative(slot):
    kind, dest = DYNAMIC[slot]
    require(kind == "relative", "dynamic slot")
    return dest


def instructions(a):
    size = extent(a)
    ins = list(CS.disasm(read(a, size), a))
    require(sum(i.size for i in ins) == size, "incomplete disassembly")
    return ins


def label(i):
    return (i.mnemonic+" "+i.op_str).strip()


def witness(i):
    return dict(address=i.address, raw=bytes(i.bytes).hex(), text=label(i))


def at(code, addr):
    return one(i for i in code if i.address == addr)


def ordered(code, labels):
    it = iter(code)
    result = []
    for value in labels:
        found = next((i for i in it if label(i) == value), None)
        require(found is not None, "missing instruction "+value)
        result.append(witness(found))
    return result


def calls(code):
    out = []
    for i in code:
        if i.mnemonic != "call":
            continue
        op = i.operands[0]
        if op.type == X86_OP_IMM:
            out.append(dict(**witness(i), destination=op.imm))
        elif op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            slot = i.address+i.size+op.mem.disp
            out.append(dict(**witness(i), slot=slot, destination=DYNAMIC[slot][1]))
    return out


def edges(code, dest):
    return [c for c in calls(code) if c["destination"] == dest]


def location(addr, suffix, line, column):
    p = relative(addr)
    n, row, col = struct.unpack("<QII", read(addr+8, 16))
    require(read(p, n).endswith(suffix.encode()) and (row, col) == (line, column), "location")
    return dict(address=addr, path=p, suffix=suffix, line=row, column=col)


def check_anchors():
    # Previous compiler outputs supply independently attributed hash, encoding
    # and runtime bodies. The legacy capacity helper still has three fields.
    out = {}
    for key, entry in json.loads((HERE/"anchors.json").read_bytes()).items():
        a = int(key, 16)
        n, p = entry["size"], entry["offset"]
        src = Path(entry["source"]).read_bytes()[p:p+n]
        require(len(src) == n == extent(a) and sha(src) == entry["source_sha256"], "anchor")
        b = read(a, n)
        holes = entry["fields"]
        require(holes == ([12, 384, 397] if a == LENGTH[0] else []), "anchor mask")
        check = bytearray(b)
        for off in holes:
            check[off:off+4] = bytes(4)
        require(check == src, "registered body mismatch "+key)
        out[key] = dict(fde=FDE[a], length=n, raw_equal=sum(x == y for x, y in zip(src, b)),
                        target_sha256=sha(b), masked_offsets=holes)
    require({int(s, 16) for s in out} ==
            {ONCE, ABSORB, SQUEEZE, UINT, *HASH, *LENGTH, *ENCODE, 0x1432060, 0x14328c0},
            "missing anchor")
    legacy = LENGTH[0]
    require(relative(legacy+16+number(read(legacy+12, 4))) == 0x14328c0, "legacy size")
    out[hex(legacy)]["overflow_locations"] = [
        location(legacy+off+4+number(read(legacy+off, 4)), path, row, col)
        for off, path, row, col in [(384, "transaction/legacy.rs", 132, 30), (397, "header.rs", 170, 9)]
    ]
    return out


def compare(a, obj):
    # This is an observed binding check. Decoded #115 operands are never
    # presented as source-derived placements.
    raw = bytes.fromhex(obj["raw"])
    require(extent(a) == len(raw), "complete compiler and native extents")
    body = read(a, len(raw))
    decoded = {}
    for i in instructions(a):
        if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
            decoded[i.address-a+i.imm_offset] = 4
        elif i.disp_size == 4 and any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP
                                    for o in i.operands):
            decoded[i.address-a+i.disp_offset] = 2 if i.mnemonic == "lea" else 9
    require(list(decoded.items()) == [tuple(v) for v in obj["fields"]], "field positions")
    fields = {}
    clean = bytearray(body)
    for off, kind in decoded.items():
        dest = a+off+4+number(body, off)
        fields[off] = dict(kind=kind, address=dest, destination=relative(dest) if kind == 9 else dest)
        clean[off:off+4] = bytes(4)
    require(clean == raw, "unmasked difference")
    return dict(start=a, size=len(raw), fde=FDE[a], target_sha256=sha(body),
                raw_equal=sum(x == y for x, y in zip(body, raw)),
                outside_fields=len(raw)-4*len(fields), fields=fields)


def edge_checks():
    base = instructions(0x5b57860)
    forward = ordered(base, [
        "mov rax, qword ptr [rbx + 0x340]", "mov r15, qword ptr [rcx + 0x338]",
        "imul r13, rax, 0x150", "xor ebp, ebp", "lea rbx, [rsp + 8]", "lea r12, [rsp + 0x20]",
        "mov rdi, r15", "call 0x5adfc70", "movups xmm0, xmmword ptr [rax]",
        "movups xmm1, xmmword ptr [rax + 0x10]", "movaps xmmword ptr [rsp + 0x30], xmm1",
        "movaps xmmword ptr [rsp + 0x20], xmm0", "mov rax, qword ptr [rsp + 0x18]",
        "mov qword ptr [rsp + 8], rax", "mov qword ptr [rsp + 0x10], rbp",
        "mov qword ptr [rsp + 0x40], rbx", "mov rsi, r12", "call 0x57c5120",
        "add r15, 0x150", "inc rbp", "add r13, -0x150", "jne 0x5b57940",
    ])
    builders = [ordered(list(CS.disasm(read(site, 30), site)), [
        "call 0x5adfc70", "movups xmm0, xmmword ptr [rax]",
        "movups xmm1, xmmword ptr [rax + 0x10]", "movaps xmmword ptr [rsp + 0x1d0], xmm1",
        "movaps xmmword ptr [rsp + 0x1c0], xmm0",
    ]) for site in (0x5602e7d, 0x5606ed5)]
    return dict(forwarder=forward, builders=builders)


def once():
    # The force flag in the initializer selects this path. 3 is fresh, 1
    # running, 2 poisoned, 0 complete. Bit 2 marks queued waiters.
    code = instructions(ONCE)
    return ordered(code, [
        "mov qword ptr [rbp - 0x50], rcx", "mov qword ptr [rbp - 0x48], rdx", "mov rbx, rdi",
        "mov eax, dword ptr [rdi]", "test esi, esi", "je 0x5c87e79", "jmp 0x5c87d9d",
        "or edx, 1", "lock cmpxchg dword ptr [rbx], edx", "je 0x5c87e28",
        "mov ecx, eax", "and ecx, 3", "mov edx, eax", "and edx, 4", "lea esi, [rcx - 2]",
        "cmp esi, 2", "jb 0x5c87d90", "cmp ecx, 1", "jne 0x5c87e6a",
        "cmp ecx, 2", "sete dl", "mov dword ptr [rbp - 0x40], 0",
        "mov rdi, qword ptr [rbp - 0x48]", "mov rax, qword ptr [rbp - 0x50]",
        "call qword ptr [rax + 0x20]", "mov eax, dword ptr [rbp - 0x40]",
        "xchg dword ptr [rbx], eax", "test al, 4", "je 0x5c87e6a",
        "mov eax, 2", "xchg dword ptr [rbx], eax",
    ])


def hashing(tag):
    code = instructions(HASH[tag])
    sizes = edges(code, LENGTH[tag])
    field, = edges(code, ENCODE[tag])
    require(len(sizes) == (2 if tag else 1), "signed size calls")
    if tag:
        prefix = one(i for i in code if label(i) == f"mov byte ptr [rax], {tag}")
        require(sizes[0]["address"] < prefix.address < sizes[1]["address"] < field["address"],
                "tag and field order")
        signed = ordered(code, [
            "mov r14, rdx", "mov qword ptr [rsp + 0x28], rsi", label(prefix),
            "mov rdi, qword ptr [rsp + 0x28]", field["text"], "cmp byte ptr [r14 + 0x40], 0",
            "mov eax, 1", "mov ebx, 0x80", "cmovne ebx, eax", "mov byte ptr [rax + rsi], bl",
            "mov rdi, r14", "call 0x144f4e0", "add r14, 0x20", "mov rdi, r14", "call 0x144f4e0",
        ])
        signature_calls = edges(code, UINT)
    else:
        require(sizes[0]["address"] < field["address"], "legacy size call")
        signed = ordered(code, ["mov r14, rdx", "mov r15, rsi", "mov qword ptr [rsp + 0x18], 0",
                                "mov rdi, r15", "mov rsi, r14", field["text"]])
        legacy = instructions(ENCODE[0])
        plain, = edges(legacy, 0x1432060)
        signed += ordered(legacy, [
            "mov r14, rsi", "lea rbp, [r14 + 0x20]", plain["text"],
            "movzx eax, byte ptr [r14 + 0x40]", "cmp byte ptr [r12], 0", "je 0x1432653",
            "mov rcx, qword ptr [r12 + 8]", "lea rax, [rax + rcx*2]", "shr rcx, 0x3f",
            "add rax, 0x23", "adc rcx, 0", "add al, 0x1b", "mov rdi, r14",
            "call 0x144f4e0", "mov rdi, rbp", "call 0x144f4e0",
        ])
        signature_calls = edges(legacy, UINT)
    first, last = edges(code, ABSORB)
    squeeze, = edges(code, SQUEEZE)
    require(len(signature_calls) == 2 and field["address"] < first["address"] < last["address"]
            < squeeze["address"], "hash call order")
    padding = one(i for i in code if i.mnemonic == "mov" and i.op_str.startswith("byte ptr [rsp + ")
                  and i.op_str.endswith("], 1"))
    high = one(i for i in code if i.mnemonic == "or" and i.op_str.startswith("byte ptr [rsp + ")
               and i.op_str.endswith("], 0x80"))
    require(first["address"] < padding.address < high.address < last["address"], "Keccak padding")
    rate = ordered(code, [
        "mov ecx, 0x88", first["text"], label(padding), label(high), "mov edx, 0x88", "mov ecx, 0x88",
        last["text"], "mov edx, 0x20", "mov ecx, 0x88", squeeze["text"],
    ])
    return dict(body=HASH[tag], size_calls=sizes, encoding_call=field, signature_calls=signature_calls,
                signed_input=signed, keccak=rate)


def arm(root, obj):
    tag = obj["tag"]
    dest = ROOT+obj["label"]
    require(TABLE+number(read(TABLE+4*tag, 4)) == dest, "table target")
    rows = instructions(ROOT)
    ins = [i for i in rows if dest <= i.address < dest+20]
    require(label(ins[0]) == f"lea rax, [rdi + {obj['cache']:#x}]"
            and label(ins[1]) == f"mov ecx, dword ptr [rdi + {obj['state']:#x}]"
            and label(ins[2]) == "test ecx, ecx" and obj["state"] == obj["cache"]+32
            and obj["fresh"] == 3 and obj["signed_offset"] == 16, "fresh branch")
    if tag == 0:
        require(label(ins[3]) == "jne 0x5adfd43", "legacy zero-state branch")
        cold = ins[3].operands[0].imm
    else:
        require(label(ins[3]) == "je 0x5adfc99", "typed zero-state branch")
        cold = ins[3].address+ins[3].size
    off = obj["call_field"]
    init = root["fields"][off]["destination"]
    miss = [i for i in rows if cold <= i.address < ROOT+off+9]
    expected = ["lea rsi, [rdi + 0x10]", f"add rdi, {obj['cache']:#x}", "mov rbx, rax",
                f"call {init:#x}", "mov rax, rbx", "pop rbx", "ret"]
    require([label(i) for i in miss] == expected, "miss call ABI")
    init_body = compare(init, obj["init"])
    fields = init_body["fields"]
    vt = fields[48]["address"]
    require(fields[64]["destination"] == ONCE and fields[55]["address"] == 0x64bc900,
            "Once runtime and location")
    state = ordered(instructions(init), [
        "mov eax, dword ptr [rdi + 0x20]", "test eax, eax", f"jne {init+8:#x}", "ret",
        "lea rax, [rsp + 0x10]", "mov qword ptr [rax], rsi", "mov qword ptr [rax + 8], rdi",
        "add rdi, 0x20", "lea rdx, [rsp + 8]", "mov qword ptr [rdx], rax", "push 1", "pop rsi",
    ])
    require(bytes.fromhex(obj["vtable"]) == read(vt, 40), "vtable contents")
    methods = []
    for slot in (24, 32):
        addr = relative(vt+slot)
        method = compare(addr, obj["callback"])
        function, path, panic = method["fields"].values()
        require(function["destination"] == HASH[tag] and path["address"] == 0x64bca58
                and panic["destination"] == 0x1680c10, "wrong callback dispatch")
        actual = instructions(addr)
        call, = edges(actual, HASH[tag])
        method["writes"] = ordered(actual, [
            "mov rax, qword ptr [rdi]", "mov rsi, qword ptr [rax]", "mov rbx, qword ptr [rax + 8]",
            "mov qword ptr [rax], 0", "test rsi, rsi", f"lea rdx, [rsi + {obj['signature']:#x}]",
            "mov rdi, rsp", *([] if tag else ["xor ecx, ecx"]), call["text"],
            "movups xmm0, xmmword ptr [rsp]", "movups xmm1, xmmword ptr [rsp + 0x10]",
            "movups xmmword ptr [rbx + 0x10], xmm1", "movups xmmword ptr [rbx], xmm0",
        ])
        methods.append(dict(method, slot=slot))
    return dict(tag=tag, variant=obj["variant"], arm=dest, cache=obj["cache"], state=obj["state"],
                signed_offset=obj["signed_offset"], signature=obj["signature"],
                vtable=vt, gate=[witness(i) for i in ins[:4]], cold=[witness(i) for i in miss],
                once_arguments=state, initializer=init_body, methods=methods, hashing=hashing(tag))



def constructor_witnesses(obj):
    # Separate system-transaction path with a real #115 empty cache. The row
    # payload begins at rsp+0xb0 here, without the envelope discriminant.
    ins = instructions(0x176d6c0)
    calls_by_tag = [0x176d128, 0x176d203, 0x176d171, 0x176d1ba, 0x176d0df]
    report = []
    for arm, init in zip(obj["arms"], calls_by_tag, strict=True):
        state = 0xb0+arm["state"]-arm["signed_offset"]
        name = f"dword ptr [rsp + {state:#x}]"
        marker = one(n for n, i in enumerate(ins) if label(i) == f"mov {name}, 3")
        gate = ins[marker:marker+5]
        require([label(i) for i in gate[1:4]] ==
                [f"lea r14, [rsp + {state-32:#x}]", f"mov eax, {name}", "test eax, eax"]
                and gate[4].mnemonic == "jne", "actual cold state")
        start = one(n for n, i in enumerate(ins) if i.address == gate[4].operands[0].imm)
        branch = ins[start:start+4]
        require([label(i) for i in branch] == ["lea rsi, [rsp + 0xb0]", "mov rdi, r14",
                f"call {init:#x}", f"mov ebp, {name}"], "uninitialized signed transaction")
        report.append(dict(tag=arm["tag"], instructions=[witness(i) for i in gate+branch]))
    return report


def inspect(obj):
    root = compare(ROOT, obj["root"])
    compare(PEER, obj["root"])
    require(obj["alias_count"] == 2 and root["fields"][7]["destination"] == TABLE, "root")
    code = instructions(ROOT)
    require(label(at(code, 0x5adfc99)) == "pop rbx" and label(at(code, 0x5adfc9a)) == "ret", "hit")
    gate = ordered(code, ["mov rax, qword ptr [rdi]", "movsxd rax, dword ptr [rcx + rax*4]",
                          "add rax, rcx", "jmp rax"])
    mappings = [arm(root, row) for row in obj["arms"]]
    require([row["tag"] for row in mappings] == list(range(5)), "all tags")
    wrappers = [root]+[v for r in mappings for v in [r["initializer"], *r["methods"]]]
    require(len({w["start"] for w in wrappers}) == 16, "distinct helper functions")
    totals = {k: sum(w[k] for w in wrappers) for k in ("raw_equal", "size", "outside_fields")}
    totals["fields"] = sum(len(w["fields"]) for w in wrappers)
    require(totals == dict(raw_equal=1214, size=1376, outside_fields=1172, fields=51), "compiler totals")
    return dict(root=root, table=TABLE, jump=gate, callers=edge_checks(), once=once(),
                locations=[location(0x64bc900, "once.rs", 219, 20),
                           location(0x64bca58, "once.rs", 219, 49)],
                compiler_comparison=totals, variants=mappings)


def controls(obj, evidence):
    # Run each corruption through the normal verifier after the digest check.
    # No target or evidence file is ever modified.
    from unittest.mock import patch

    cases = [
        ("stride", 0x5b57978+3), ("wrong index call", 0x5b57973+1),
        ("initialized branch", 0x5adfc93), ("force", ONCE+0x22),
        ("callback slot", 0x5c87e44+2), ("publication", 0x5c87e4a),
        ("legacy parity", 0x1432657+1), ("legacy chain", 0x14325d7+3),
    ]
    for row in evidence["variants"]:
        tag = row["tag"]
        h = row["hashing"]
        cases.extend([
            ("jump table", TABLE+4*tag), ("cache offset", row["arm"]+3),
            ("initialization state offset", row["arm"]+9),
            ("typed initializer", row["cold"][3]["address"]+1),
            ("signature offset", row["methods"][1]["writes"][5]["address"]+3),
            ("field encoder slot", h["encoding_call"]["address"]+2),
            ("hash write", row["methods"][1]["writes"][-1]["address"]),
            ("output length", h["keccak"][-3]["address"]+1),
        ])
        if tag:
            cases.append(("type byte", h["signed_input"][2]["address"]+2))
    original = read
    failures = []
    for name, addr in cases:
        def flip(start, n):
            b = original(start, n)
            if start <= addr < start+n:
                b = bytearray(b)
                b[addr-start] ^= 1
                return bytes(b)
            return b
        with patch.dict(globals(), {"read": flip}):
            try:
                inspect(obj)
            except (ValueError, KeyError) as e:
                failures.append(dict(name=name, address=addr, reason=str(e)))
            else:
                raise ValueError(f"accepted {name} at {addr:#x}")
    for tag, row in enumerate(evidence["variants"]):
        slot = row["vtable"]+32
        other = evidence["variants"][(tag+1) % 5]["methods"][1]["start"]
        with patch.dict(DYNAMIC, {slot: ("relative", other)}):
            try:
                inspect(obj)
            except ValueError as e:
                failures.append(dict(name="wrong callback", address=slot, reason=str(e)))
            else:
                raise ValueError("accepted callback swap")
    return failures


def run():
    require(SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
    obj = json.loads((HERE/"object.json").read_bytes())
    result = inspect(obj)
    result.update(target_sha256=SHA, source=source(), anchors=check_anchors(),
                  independent_constructors=constructor_witnesses(obj),
                  objects_sha256=sha((HERE/"object.json").read_bytes()))
    result["negative_controls"] = controls(obj, result)
    print("node115", SHA)
    print("0x5b57943 -> 0x5adfc70 -> 32 bytes -> 0x57c5120 at 0x5b57973, stride 336")
    print("OnceLock fresh 3, uncontended CAS to 1, dispatch +32 at 0x5c87e44, publish 0 at 0x5c87e4a")
    for row in result["variants"]:
        print(row["tag"], row["variant"], "cache", hex(row["cache"]), "signature from signed",
              hex(row["signature"]), "init", hex(row["initializer"]["start"]), "method",
              hex(row["methods"][1]["start"]), "hash", hex(row["hashing"]["body"]),
              "encoder", hex(row["hashing"]["encoding_call"]["destination"]))
    print("PASS 5 independent state-3 constructor paths at 0x176d6c0")
    print("compiler", result["compiler_comparison"])
    print("prior anchors", len(result["anchors"]), "bytes", sum(x["length"] for x in result["anchors"].values()),
          "with legacy capacity helper fields at 12, 384, 397")
    print("PASS", len(result["negative_controls"]), "corruptions rejected")
    return (json.dumps(result, indent=2)+"\n").encode()


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    p.add_argument("--record", action="store_true")
    args = p.parse_args()
    b = run()
    path = HERE/"records.json"
    if args.record:
        path.write_bytes(b)
    require(b == path.read_bytes(), "stale comparison")
    print("records.json", sha(b))
