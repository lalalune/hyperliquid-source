"""Check the twelve Storage graph sites and one incoming Debug cell independently."""
from collections import Counter
import csv
from struct import iter_unpack

import capstone as cs

from capture import ROOT, LENGTH, TARGET, UTF, check, sha, u
from predict import dynamic, signed


def main():
    data = u.load_target()
    check(sha(data.data) == TARGET, "#115 digest")
    relative = {a: d for a, info, d in iter_unpack("<QQq", dynamic(data, ".rela.dyn")) if info == 8}
    count = Counter()
    dis = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    dis.detail = True
    earlier = ROOT/"research/work-items/RE-009-i3910-storage-integration"
    print("#115", TARGET)
    with (earlier/"edges.tsv").open() as f:
        for row in csv.DictReader(f, delimiter="\t"):
            if row["target"] not in {hex(a) for a in LENGTH}:
                continue
            a, pc, field, dest = (int(row[s], 16) for s in ("start", "pc", "field", "target"))
            end = data.fdes[a]["end"]
            ins = next(i for i in dis.disasm(data.body(a, end-a), a) if i.address == pc)
            check(ins.mnemonic == row["instruction"] and field+4 == ins.address+ins.size,
                  "incoming instruction boundary")
            value = field+4+signed(data.body(field, 4), 0)
            if row["mode"] == "rip":
                check(any(op.type == cs.CS_OP_MEM and op.mem.base == cs.x86.X86_REG_RIP and
                          op.mem.disp+field+4 == value for op in ins.operands), "incoming GOT operand")
                check(value == int(row["slot"], 16) and relative[value] == dest, "incoming RELATIVE")
            else:
                check(row["mode"] == "branch" and int(ins.operands[0].imm) == value == dest, "direct edge")
            check(data.fdes[dest]["end"] == dest+LENGTH[dest], "incoming destination")
            count[row["lane"]] += 1
            print(row["lane"], hex(a), hex(pc), ins.mnemonic, ins.bytes.hex(), hex(value), hex(dest))
    check(count == {"storage": 4, "dependency": 8}, "incoming edge counts")
    check(relative[0x64375d8] == UTF and data.fdes[UTF]["end"] == UTF+LENGTH[UTF], "formatter slot")
    print("dependency pointer", hex(0x64375d8), hex(UTF))


if __name__ == "__main__":
    main()
