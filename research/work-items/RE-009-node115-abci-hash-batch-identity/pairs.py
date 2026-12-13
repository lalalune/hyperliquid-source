"""Test specific layout hypotheses across native #115 instances, without source credit."""
import sys

from check import HERE, Target, operands, require, sha

# Scope, two starts, expected difference in each changed non-PC operand,
# expected number of changes. The two apply_block bodies have unequal extents.
PAIRS = [
    ("action", 0x54848e0, 0x54851a0, 0xb70, 25),
    ("freeze", 0x5485a60, 0x5485f80, 0, 0),
    ("batch", 0x5618890, 0x5618990, 0, 0),
    ("producer", 0x5b5c380, 0x5b5c2d0, 0, 0),
    ("batch_collect", 0x564bc00, 0x564b740, 0, 0),
    ("capture_slow", 0x4e46090, 0x4e47350, 0, 0),
    ("capture_live", 0x26a21b0, 0x4e46090, 0, 0),
    ("emit", 0x2d4ca40, 0x4e3a7a0, 0, 0),
    ("tracker_live", 0x27606d0, 0x2760bc0, 1, 2),
    ("end_root", 0x5a07ec0, 0x5a08720, 0xb70, 9),
    ("tracker_slow", 0x5afa7f0, 0x5afadd0, 1, 2),
]


def pair(t, role, a, b, delta, expected, rows):
    left, right = t.body(a), t.body(b)
    require(len(left) == len(right), role)
    first, second = t.disassemble(a,left), t.disassemble(b,right)
    targets = [operands(instructions, base, base+len(left))
               for instructions,base in ((first,a),(second,b))]
    require(targets[0].keys() == targets[1].keys(), "different PC-relative field map")
    pc = {insn.address-a:off for off,(insn,_) in targets[0].items()}
    changes = redirected = 0
    for i,(x,y) in enumerate(zip(first,second,strict=True)):
        offset = x.address-a
        require(offset == y.address-b and x.size == y.size and x.id == y.id, hex(x.address))
        if offset in pc:
            off = pc[offset]
            u, v = (m[off][1] for m in targets)
            field = off-offset
            kind = "pc"
            redirected += u != v
        elif x.bytes == y.bytes:
            continue
        else:
            changes += 1
            if x.disp != y.disp:
                field = x.disp_offset
                require(field == y.disp_offset and x.disp_size == y.disp_size == 4, role)
                u, v = x.disp, y.disp
                kind = "displacement"
            else:
                field = x.imm_offset
                require(field == y.imm_offset and x.imm_size == y.imm_size == 4, role)
                u, v = x.operands[-1].imm, y.operands[-1].imm
                kind = "immediate"
            require(v-u == delta, hex(x.address))
            if role.startswith("tracker"):
                require((x.op_str,y.op_str) == ("edi, 0xa","edi, 0xb"), role)
                for insn,base,m in ((first[i+1],a,targets[0]),(second[i+1],b,targets[1])):
                    slot = m[insn.address-base+insn.disp_offset][1]
                    require(insn.mnemonic == "call" and slot == 0x64e4ea8 and
                            t.relative[slot] == 0x4524e40, "tracker destination")
        require(0 < field <= x.size-4 and x.bytes[:field] == y.bytes[:field] and
                x.bytes[field+4:] == y.bytes[field+4:], hex(x.address))
        rows.append((role,hex(x.address),hex(y.address),x.mnemonic,kind,hex(u),hex(v),
                     x.bytes.hex(),y.bytes.hex()))
    require(changes == expected, role)
    print(role, len(left), "bytes per FDE,", len(first), "instructions,", len(pc),
          "external fields,", redirected, "different effective VAs,", changes, "other changed operands")


def main():
    t = Target()
    rows = [("role","left_va","right_va","op","field","left_value","right_value","left_bytes","right_bytes")]
    for args in PAIRS:
        pair(t,*args,rows)
    extents = [len(t.body(a)) for a in (0x5a04e40,0x5a06600)]
    require(extents == [6072,6326], "apply_block extent drift")
    print("apply_block", *extents, "unequal length, no offset comparison")
    # Reject a hypothesis off by one machine word on the action pair.
    try:
        pair(t,"action",0x54848e0,0x54851a0,0xb78,25,[])
    except ValueError as error:
        require(str(error) == "0x5484961", "wrong first difference")
        print("0xb78 rejected at", error)
    else:
        raise ValueError("wrong delta accepted")
    data = "".join("\t".join(r)+"\n" for r in rows).encode()
    path = HERE/"pairs.tsv"
    if sys.argv[1:] == ["--write"]:
        path.write_bytes(data)
    require(data == path.read_bytes(), "native pairs drift")
    print(path.name, sha(data))


if __name__ == "__main__":
    main()
