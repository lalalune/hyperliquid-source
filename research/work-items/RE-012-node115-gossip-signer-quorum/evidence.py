"""RE-012. Export exact signer-check sites and repeat with altered machine operands."""
import hashlib
import json
import sys

import capstone as cs
from cases import HERE, Policy, LEFT, RIGHT, SHA256, load_image, lists, derive
from policy import BUILD_A, BUILD_B, CHAIN_SET, OTHER_COUNT

SLOTS = {
    0x64e00c8: CHAIN_SET, 0x64e0ad0: LEFT, 0x64e0af0: RIGHT, 0x64e0ad8: 0x1536a90,
    0x64dfff8: 0x64efc80, 0x64e0000: 0x64efcb0, 0x64efc80: BUILD_B, 0x64efcb0: BUILD_A,
    0x64e0990: 0x1629690, 0x64e0ae8: 0x5c9b830,
}
FOCUS = [LEFT, RIGHT, CHAIN_SET, OTHER_COUNT, BUILD_A, BUILD_B]
STRINGS = {
    0x464c0d: b"non-testing local chain", 0x4449ac: b"\x0finvalid voter: ",
    0x44a8ce: b"'failed to recover voters, first error: ",
    0x439974: b"\xc0\n WARN >>> \xc0\x04 @@ \xc0\x1a @@ [n_failed_signatures: \xc0\x10] @ [signature: \xc0\x03]\n\n\0",
}


def raw(im, pc, length):
    start = im.offset(pc)
    return im.blob[start:start+length]


def record(run, tables, cases):
    im = run.image
    rel = im.relative()
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    for slot, addr in SLOTS.items():
        assert rel[slot] == addr
    for pc, data in STRINGS.items():
        assert raw(im, pc, len(data)) == data, hex(pc)
    reached = run.machine.seen.copy()
    fdes, insns = {}, {}
    for start in sorted({im.fde(pc)[0] for pc in reached} | set(FOCUS)):
        _, end = im.exact_fde(start)
        body = raw(im, start, end-start)
        decoded = list(md.disasm(body, start))
        assert sum(op.size for op in decoded) == len(body)
        hits = [op for op in decoded if op.address in reached]
        for op in hits:
            assert run.machine.cache[op.address].size == op.size, hex(op.address)
        fdes[hex(start)] = dict(end=hex(end), file=im.offset(start), instructions=len(decoded),
                                visited=len(hits), sha256=hashlib.sha256(body).hexdigest())
        if start in FOCUS:
            insns.update({op.address:op for op in decoded})
    assert sum(f["visited"] for f in fdes.values()) == len(reached)
    assert all(pc in reached for pc in (
        0x14cdaf4, 0x1506e69, 0x1506f1e, 0x15071b3, 0x1507252, 0x15073fd, 0x1507591,
        0x150777f, 0x15077d4, 0x1507a9f, 0x1507c8e, 0x1507d6e, 0x14c3073, 0x14c32e6))
    return dict(
        target_sha256=SHA256, capstone=cs.__version__,
        fdes=fdes, slots={hex(k):hex(v) for k,v in SLOTS.items()},
        instructions={hex(pc):[op.bytes.hex(), op.mnemonic+" "+op.op_str, pc in reached]
                      for pc,op in sorted(insns.items())},
        strings={hex(k):v.hex() for k,v in STRINGS.items()},
        tables=[dict(gate=hex(side), chain=chain, addresses=[a.hex() for a in keys])
                for (side, chain), keys in tables.items()],
        steps=run.machine.steps, unique_instructions=len(reached), cases=len(cases.splitlines())-1,
        case_sha256=hashlib.sha256(cases.encode()).hexdigest(),
    ), insns


def controls(run, tables, insns):
    # Compare the same lists with only the indicated decoded byte changed.
    # No writes to the ELF. Modifications affect only Machine.read_code.
    out = {}
    a, b = tables[LEFT, 1], tables[LEFT, 3]
    c, d = tables[RIGHT, 1], tables[RIGHT, 3]
    for pc, mode, side, chain, rows in [
        (0x1507591, "condition", LEFT, 1, a),
        (0x1507576, "immediate", LEFT, 1, a),
        (0x1507584, "shift", LEFT, 1, a),
        (0x150705c, "condition", LEFT, 3, b),
        (0x150714e, "condition", LEFT, 1, [a[0], a[0]]),
        (0x14cd43c, "immediate", LEFT, 1, a),
        (0x14cd975, "immediate", LEFT, 3, [b[0], b[1], b[3]]),
        (0x14c32e6, "condition", RIGHT, 3, []),
        (0x14c3099, "condition", RIGHT, 3, [d[0]]),
        (0x14c452a, "immediate", RIGHT, 1, []),
        (0x14c46fa, "immediate", RIGHT, 3, []),
        (0x150794c, "condition", RIGHT, 1, [c[0]]),
        (0x14c45c1, "immediate", RIGHT, 3, [d[0]]),
    ]:
        op = insns[pc]
        if mode == "condition":
            index = 1 if op.bytes[0] == 0x0f else 0
        else:
            assert op.imm_size != 0
            index = op.imm_offset
        before = run.check(side, chain, rows)
        value = (1 if mode == "shift" else op.bytes[index] ^ 1)
        run.set_code_patch({pc+index:value})
        try:
            after = run.check(side, chain, rows)
        finally:
            run.set_code_patch({})
        assert before != after, (hex(pc),before,after)
        out[hex(pc)] = dict(offset=index, byte=value, before=before, after=after,
                            gate=hex(side), chain=chain, rows=[x.hex() for x in rows])
    return out


if __name__ == "__main__":
    run = Policy(load_image())
    tables = lists(run)
    cases = derive(run, tables)
    assert cases.encode() == (HERE/"cases.tsv").read_bytes()
    result, insns = record(run, tables, cases)
    result["controls"] = controls(run, tables, insns)
    path = HERE/"records.json"
    data = json.dumps(result, indent=2)+"\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(data)
    assert path.read_bytes() == data.encode()
    print(SHA256, result["cases"], "cases", result["steps"], "steps",
          result["unique_instructions"], "visited", len(result["controls"]), "changed decisions")
