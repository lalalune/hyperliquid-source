"""Decode the two prefix deletion LSDAs and walk the local cleanup blocks."""
import json
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86_const import X86_OP_IMM, X86_REG_RIP
from revm import HERE, SHA, require, sha, u

CALLER, SCANNER = 0x3c27d10, 0x3d4a1f0
RESUME, PANIC, FREE = 0x63f0a50, 0x1680cab, 0x635de30
ITER, OPTIONS, ROWS, ERROR = 0x3d55df0, 0x46eccb0, 0x3d55e60, 0x3d57b50


def records(data):
    # Only the observed omitted LPStart, indirect PC-relative type table
    # and ULEB128 call-site format. Type/action interpretation stays open.
    require(data[:2] == b"\xff\x9b" and data[3] == 1 and
            data[2] < 128 and 3+data[2] <= len(data), "header")
    pos = 4

    def uleb():
        nonlocal pos
        value = 0
        for shift in range(0, 35, 7):
            require(pos < len(data), "short ULEB")
            b = data[pos]
            pos += 1
            value |= (b & 127) << shift
            if b < 128:
                return value
        raise ValueError("long ULEB")

    length = uleb()
    end = pos+length
    entries = []
    while pos < end:
        start, size, pad, action = uleb(), uleb(), uleb(), uleb()
        require(size and (not entries or entries[-1][1] <= start), "range order")
        entries.append((start, start+size, pad, action))
    require(pos == end, "call-site length")
    return entries


def check(t, base, row):
    target = t.body(base)
    fde = t.fdes[base]
    raw = bytes.fromhex(row["lsda_hex"])
    require(row["unwind"]["target"] == fde and sha(target) == row["target_body_sha256"] and
            t.read(fde["lsda"], len(raw)) == raw, "frame and LSDA")
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    ins = {i.address: i for i in md.disasm(target, base)}
    require(sum(i.size for i in ins.values()) == len(target), "decode extent")

    def callee(i):
        op = i.operands[0]
        if op.type == X86_OP_IMM:
            return op.imm
        if op.mem.base == X86_REG_RIP:
            return t.relative[i.address+i.size+op.mem.disp]
        require(i.address == 0x3c27d8b and i.op_str == "qword ptr [rax]", "dynamic call")
        return "dynamic"

    def paths(pc, visited=()):
        require(pc in ins and pc not in visited, "local path")
        i = ins[pc]
        nxt, visited = pc+i.size, visited+(pc,)
        if i.mnemonic == "call":
            dest = callee(i)
            if dest in (RESUME, PANIC):
                return [(dest,)]
            return [(dest,)+p for p in paths(nxt, visited)]
        if i.mnemonic in ("je", "jmp"):
            branch = paths(i.operands[0].imm, visited)
            return branch if i.mnemonic == "jmp" else branch+paths(nxt, visited)
        require(i.mnemonic in ("mov", "lea", "test", "xor", "cmp"), "cleanup opcode")
        return paths(nxt, visited)

    def release(*items):
        return {items+(RESUME,), items+(FREE, RESUME)}

    second = {(PANIC,)}
    owned = {(0x3cfb490, RESUME)}
    expected = {
        CALLER: {0x3c27d8b: owned, 0x3c27e1a: owned, 0x3c27e52: owned, 0x3c27f0f: second},
        SCANNER: {
            0x3d4a436: release(ITER, ROWS),
            0x3d4a4b0: release(ITER, ROWS) | release(ERROR, ITER, ROWS),
            0x3d4a4dc: release(ROWS, ITER), 0x3d4a59b: release(OPTIONS, ROWS),
            0x3d4a5b6: second, 0x3d4a5dd: second, 0x3d4a5f9: second, 0x3d4a603: second,
        },
    }[base]
    entries = records(raw)
    require(len(entries) == (6 if base == CALLER else 10), "site count")
    print(hex(base), "LSDA", hex(fde["lsda"]), raw.hex())
    found = set()
    for lo, hi, pad, action in entries:
        a, b = base+lo, base+hi
        require(a in ins and (b in ins or b == fde["end"]), "range boundary")
        calls = [i for pc, i in ins.items() if a <= pc < b and i.mnemonic == "call"]
        print(hex(a), hex(b), "pad", hex(base+pad) if pad else "-", "action", action)
        if not pad:
            require(not action and not any(i.address in expected for i in calls), "unprotected")
            continue
        seq = paths(base+pad)
        require(calls and len(seq) == len(set(seq)), "empty or repeated path")
        for i in calls:
            require(i.address in expected and expected[i.address] == set(seq)
                    and action == int(set(seq) == second), "wrong cleanup")
            dest = callee(i)
            print(" ", hex(i.address), "calls", hex(dest) if isinstance(dest, int) else dest,
                  "paths", " / ".join(" ".join(map(hex, p)) for p in seq))
            found.add(i.address)
    require(found == expected.keys(), "protected calls")
    for changed in (raw[1:], raw[:5+raw[4]-1]):
        try:
            records(changed)
        except ValueError:
            continue
        raise ValueError("accepted bad table")
    if base == SCANNER:
        require(callee(ins[0x3d4a273]) == 0x5d34520 and ins[0x3d4a288].op_str == "rax, rax"
                and ins[0x3d4a288].mnemonic == "test" and ins[0x3d4a28b].mnemonic == "je"
                and ins[0x3d4a28b].operands[0].imm == 0x3d4a594
                and callee(ins[0x3d4a59b]) == 0x1680c10, "null iterator route")
        for site, wrong_pad in [(0x3d4a59b, 0x3d4a5c3), (0x3d4a436, 0x3d4a5f1)]:
            require(set(paths(wrong_pad)) != expected[site], "swapped pad")


if __name__ == "__main__":
    t = u.Target()
    print(SHA)
    data, other = (json.loads((HERE/name).read_bytes()) for name in ("iterator.json", "rows.json"))
    require(data["target"] == other["target"] == SHA, "target")
    for base in (CALLER, SCANNER):
        row = data["rows"][hex(base)]
        peer = other["rows"][hex(base)]
        require(row["lsda_hex"] == peer["lsda_hex"] and row["unwind"]["target"] == peer["unwind"]["target"]
                and row["source_body_sha256"] == peer["source_body_sha256"], "build disagreement")
        check(t, base, row)
    print("Passed shifted header, truncated site tables and exchanged cleanup controls")
