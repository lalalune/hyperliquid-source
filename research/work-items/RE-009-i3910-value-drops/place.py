"""Apply only compiler RELA records to independent role assignments."""
import struct

from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

from scope import (SUBJECTS, decode,
                   one, require, secs, word)

TOKENS = {
    "block": "..block..BlockBody",
    "envelope": "..transaction..envelope..EthereumTxEnvelope",
    "header": "..block..header..Header",
    "option": "eip4895..Withdrawals",
    "wire": "alloc..vec..into_iter..IntoIter",
    "envvec": "alloc..vec..Vec",
    "dying": "10dying_next",
    "inner_iter": "IntoIter$LT$node115_archive_block..wire..ReadPrecompileInput",
    "inner_slices": "$u5b$$LP$node115_archive_block..wire..ReadPrecompileInput",
    "pair_item": "$LP$alloy_primitives..bits..address..Address",
    "guard": "..drop..DropGuard",
    "table": ".rodata._ZN",
    "message": ".rodata.constant",
    "location": ".data.rel.ro.constant",
}


def apply(va, obj, assignments, runtime):
    raw = bytes.fromhex(obj["body"])
    require(len(raw) == SUBJECTS[va], "model length")
    result = bytearray(raw)
    last = 0
    refs = []
    roles = set()
    for off, name, kind, addend in obj["fields"]:
        require(last <= off <= len(raw)-4 and raw[off:off+4] == bytes(4)
                and addend == -4, "compiler field")
        last = off+4
        if kind == 9:
            if "TransactionSignedWire" in name:
                require("..From" in name and "EthereumTxEnvelope" in name, "conversion")
                role = "converter"
            else:
                role = one(k for k in runtime if name.endswith(k))
            target = runtime[role]["slot"]
            got = secs[".got"]
            require(got["address"] <= target < got["address"]+got["size"], "GOT")
        elif name == "_Unwind_Resume":
            require(kind == 4, "PLT")
            role, target = name, runtime[name]["slot"]
        else:
            role = one(k for k in assignments if TOKENS[k] in name)
            target = assignments[role]
            require(kind == (2 if role in ("table", "message", "location") else 4), "role type")
            roles.add(role)
        struct.pack_into("<i", result, off, target+addend-va-off)
        refs.append(dict(offset=off, kind=kind, addend=addend, role=role, destination=target))
    require(roles == assignments.keys(), "unused prediction")
    return bytes(result), refs


def assemble(inputs, solved):
    return {a: apply(a, inputs[n], solved["assignments"][a], solved["runtime"])
            for a, n in SUBJECTS.items()}


def operands(a, body, fields):
    ins = decode(body, a)
    slots = {}
    indirect = []
    for i in ins:
        if any(o.type == X86_OP_MEM and o.mem.base == X86_REG_RIP for o in i.operands):
            k = 2 if i.mnemonic == "lea" else 9
            require(i.disp_size == 4 and i.mnemonic in ("mov", "call", "jmp", "lea"), "RIP reference")
            slots[i.address-a+i.disp_offset] = k
        elif i.mnemonic in ("call", "jmp"):
            op = i.operands[0]
            if op.type != X86_OP_IMM:
                indirect.append([i.address-a, i.mnemonic, i.op_str])
            elif not a <= op.imm < a+len(body):
                require(i.imm_size == 4, "rel32")
                slots[i.address-a+i.imm_offset] = 4
    require(slots == {x["offset"]: x["kind"] for x in fields}, "decoded displacement coverage")
    for f in fields:
        p = f["offset"]
        require(a+p+4+word(body, p) == f["destination"], "decoded destination")
    accepted = {"rbx", "r12", "rax", "qword ptr [rax + 0x20]"}
    require(all(x[2] in accepted for x in indirect), "other indirect target")
    return set(i.address-a for i in ins), indirect
