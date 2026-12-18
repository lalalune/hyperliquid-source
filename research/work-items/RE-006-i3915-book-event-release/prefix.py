"""RE-006 #3915. Check initialized-side counts on both journal unwind paths."""

from release import c, check, capstone, read, SLICE, TAKE, WIDE


def ranges(blob):
    check(blob[:2] == b"\xff\x9b", "omitted LPStart and indirect type table")
    _, i = c.uleb(blob, 2, len(blob))
    check(blob[i] == 1, "ULEB128 call sites")
    width, j = c.uleb(blob, i+1, len(blob))
    _, rows = c.decode(b"\xff\xff\x01" + blob[i+1:j+width])
    return blob[:j+width], rows


def main():
    im = c.load_image(expected=c.TARGET)
    print("node115", c.TARGET)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cases = {
        0x593A7A0: (0x593ACAD, 0x593AD2D, 0x593B116, TAKE),
        0x593B2F0: (0x593B7FD, 0x593B87D, 0x593BC66, TAKE),
        0x593BE40: (0x593C4A9, 0x593C51E, 0x593C992, WIDE),
        0x593CAD0: (0x593D139, 0x593D1AE, 0x593D622, WIDE),
    }
    fdes = {r["start"]: r for r in c.eh_frame_records(im.blob)[1]}
    for a, (first, second, pad, family) in cases.items():
        target, offset, stride = ((0x50A8630, 0xF0, 288) if family == TAKE
                                  else (0x50A8B10, 0x260, 296))
        row = fdes[a]
        data = read(im, a, row["end"]-a)
        ins = {addr: (name, args) for addr, _, name, args in md.disasm_lite(data, a)}
        raw, sites = ranges(read(im, row["lsda"], 256))
        print(hex(a), hex(row["end"]), "LSDA", hex(row["lsda"]), raw.hex())

        def route(call):
            (start, size, dest, action), = [r for r in sites if a+r[0] <= call < a+r[0]+r[1]]
            check(call+5 <= a+start+size, "whole call protected")
            return a+dest, action

        def count(site):
            # Find the last R14 write in the straight-line argument setup.
            for addr in reversed([p for p in ins if p < site]):
                name, args = ins[addr]
                check(name != "call" and not name.startswith("j"), "unexpected predecessor")
                if args.startswith(("r14,", "r14d,", "r14w,", "r14b,")):
                    return addr, {("xor", "r14d, r14d"): 0, ("mov", "r14d, 1"): 1}[ins[addr]]
            raise ValueError("missing count")

        for expected, call in enumerate((first, second)):
            setter, n = count(call)
            check(n == expected and ins[call] == ("call", hex(target)), "count and callee")
            check(route(call) == (pad, 0), "cleanup pad")
            print("count", n, hex(setter), read(im, setter, call+5-setter).hex(),
                  "call", hex(call), hex(target), "pad", hex(pad))

        # On success of the first call, a full-width copy to the slice
        # precedes the store of the second count. All four sites call the copy slot via R14.
        before = count(second)[0]
        steps = [p for p in ins if first < p < before]
        seq = [ins[p] for p in steps]
        slot, = [p for p in steps if ins[p][1].startswith("r14, qword ptr [rip")]
        check(read(im, slot, 3) == b"\x4c\x8b\x35" and
              slot+7+int.from_bytes(read(im, slot+3, 4), "little", signed=True) == 0x64DF508,
              "copy slot")
        check(all(name == "call" and args == "r14" or
                  (name in ("mov", "lea") and not args.startswith("r14"))
                  for name, args in seq[steps.index(slot)+1:]), "preserved copy target")
        check(seq[-4] == ("mov", f"edx, {stride:#x}") and
              seq[-3] == ("lea", f"rdi, [rsp + {offset:#x}]") and
              seq[-1] == ("call", "r14"), "first side copied")
        check(ins[pad] in (("mov", "rbx, rax"), ("mov", "r12, rax")) and
              ins[pad+3] == ("lea", f"rdi, [rsp + {offset:#x}]") and
              ins[pad+11] == ("mov", "rsi, r14") and
              ins[pad+14] == ("call", hex(SLICE[family])), "partial slice")
        check(route(pad+14) == (pad+21, 1) and
              read(im, pad+21, 2) == b"\xff\x15" and
              pad+27+int.from_bytes(read(im, pad+23, 4), "little", signed=True) == 0x64DF4C0,
              "second failure")
        print("copy", stride, read(im, slot, before-slot).hex(), "pad", read(im, pad, 27).hex(),
              "slice", hex(SLICE[family]))


if __name__ == "__main__":
    main()
