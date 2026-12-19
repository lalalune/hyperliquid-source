"""Recover the JSON end-of-value classification from compiled RPC reader tables."""
import argparse
from pathlib import Path
import sys

import capstone

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.with_name("RE-001-node115-reader-variant-rodata")))
import variants

tables = variants.tables
require = tables.require


def classify(results):
    node = tables.scan.Node()
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail = True
    layouts = set()
    for a in range(0x5cda28, 0x5cecc0, 340):
        row, data = results[a]
        f = int(row["consumer"], 16)
        require(len(data) == 340 and "StreamDeserializer" in row["symbol"], "stream reader")
        (site, base, _), = row["refs"]
        code = list(cs.disasm(node.read(f, row["length"]), f))
        at = {i.address: n for n, i in enumerate(code)}
        n = at[f + site]
        bias, limit, guard, lea, load, add, jump = code[n-3:n+4]
        require([i.mnemonic for i in code[n-3:n+4]] ==
                ["lea", "cmp", "ja", "lea", "movsxd", "add", "jmp"], "switch sequence")
        # The biased index is written as a 32-bit register, then used zero-extended.
        mem = bias.operands[1].mem
        index = load.operands[1].mem
        dst = load.operands[0].reg
        require(mem.disp == -9 and not mem.index and bias.operands[0].size == 4
                and bias.operands[0].reg == limit.operands[0].reg and limit.operands[1].imm == 84
                and base == 0 and index.base == lea.operands[0].reg and index.scale == 4
                and index.disp == 0 and index.index == dst == add.operands[0].reg == jump.operands[0].reg
                and index.base == add.operands[1].reg
                and cs.reg_name(dst)[1:] == cs.reg_name(bias.operands[0].reg)[1:], "index or bound")
        offsets = variants.offsets(row, data)[1]
        layouts.add(tuple(offsets))
        yes = offsets[0]
        split = at[guard.operands[0].imm]
        for i, brace in enumerate((123, 125)):
            cmp, je = code[split+2*i:split+2*i+2]
            require(cmp.mnemonic == "cmp" and cmp.operands[1].imm == brace
                    and cs.reg_name(cmp.operands[0].reg)[1:] == cs.reg_name(mem.base)[1:]
                    and je.mnemonic == "je" and je.operands[0].imm == f+yes, "brace split")
        no = code[split+4].address - f
        require(no != yes and set(offsets) == {yes, no}, "two local branches")
        cases = [i+9 for i, dest in enumerate(offsets) if dest == yes]
        require(cases == [9, 10, 13, 32, 34, 44, 58, 91, 93], "terminators")
        print(hex(a), hex(f), "accept", yes, "other", no, "guard", hex(guard.address))
    print("14 end-of-value switches,", len(layouts), "local layouts, 9 table cases and 2 braces")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--discover", action="store_true")
    parser.add_argument("--register", action="store_true")
    args = parser.parse_args()
    tables.BUILDS = ["rpc"]
    tables.SOURCE = (HERE / "linked.bin").relative_to(tables.ROOT).as_posix()
    tables.REPORT = (HERE / "records.json").relative_to(tables.ROOT).as_posix()
    results = tables.compare(args.out, args.discover)
    variants.check_sources(results, args.out)
    variants.readers.check_siblings(results)
    classify(results)
    tables.register(results, args.register, family="rpc-stream-switch")
    tables.objdump_check.HERE = HERE
    tables.objdump_check.main()


if __name__ == "__main__":
    main()
