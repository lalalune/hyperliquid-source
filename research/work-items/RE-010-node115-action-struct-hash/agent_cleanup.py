"""RE-010 #3912. Compare the two Agent cleanup paths without crediting unequal bytes."""
import argparse
import json

from compare_hashes import (AGENT_HASH, BUILD, HERE, SHA, byte_progress, decode_lsda, definitions,
                            destination, edge, model, read, reject, relocations, require, resume, symbol)

# GOT cell or direct call destination -> source name fragment, local #115 FDE start and end.
# The name comes from the object. The destination comes from the ELF, never from a
# relocated copy of the rebuild.
CALLS = {
    0x64df480: ("_rjem_malloc", 0x6355830, 0x63558f2),
    0x64df490: ("handle_alloc_error", 0x141e251, 0x141e264),
    0x64df498: ("raw_vec12handle_error", 0x141e264, 0x141e279),
    0x64df4a0: ("_rjem_sdallocx", 0x635de30, 0x635ded5),
    0x64df4c0: ("panic_in_cleanup", 0x1680cab, 0x1680cbf),
    0x64df508: ("memcpy", None, None),
    0x64e0130: ("Eip712$GT$9type_hash", 0x14cef90, 0x14cf1c1),
    0x64e0138: ("18encode_eip712_type", 0x169f9c0, 0x16a0363),
    0x64e0140: ("encoder6encode", 0x169e350, 0x169e59b),
    0x64e0148: ("Hasher$GT$6update", 0x5cda910, 0x5cdad3a),
    0x64e0150: ("Hasher$GT$8finalize", 0x5cdad40, 0x5cdb03d),
    0x1538a50: ("48drop_in_place", 0x1538a50, 0x1538be1),
    0x14c5390: ("71drop_in_place", 0x14c5390, 0x14c5450),
    0x14c5020: ("48drop_in_place", 0x14c5020, 0x14c51b1),
    0x63f0a50: ("_Unwind_Resume", None, None),
}


def decode(body):
    insns = {}
    pos = 0
    while pos < len(body):
        insn = model.decode(lambda start, size: body[start:start+size], pos)
        require(pos < insn.next <= len(body), "instruction boundary")
        insns[pos] = insn
        pos = insn.next
    return insns


def handler(rows, call):
    # IP - 1. A missing entry and an entry with a null landing pad are distinct.
    for row in rows:
        if 0 <= call.next - 1 - row["start_offset"] < row["byte_length"]:
            return int(row["landing_pad"], 16), row["action"]
    return None


def compare_paths(source, target, rels, src_sites, dst_sites):
    left, right = decode(source), decode(target)
    require((len(left), len(right)) == (223, 224), "instruction counts")
    # The rebuilt vector cleanup jumps to the shared resume. The target
    # falls through into another copy of that two-instruction sequence.
    require(left[0x3c9].op == "jmp" and left[0x3c9].target == 0x3f7 and
            left[0x3c9].next == 0x3cb and left[0x3f7].op == "mov" and
            left[0x3fa].op == "call", "shared resume")
    paired = dict(zip((s for s in left if s != 0x3c9),
                      (t for t in right if t not in (0x3c9, 0x3cc)), strict=True))
    pairs = list(paired.items()) + [(0x3f7, 0x3c9), (0x3fa, 0x3cc)]
    require({t for _, t in pairs} == right.keys(), "target coverage")
    fields = {r["offset"]: r for r in rels}
    calls, branches = [], 0
    for s, t in pairs:
        a, b = left[s], right[t]
        require(a.op == b.op, "instruction kind")
        x, y = source[s:a.next], target[t:b.next]
        if a.op in ("call", "calli"):
            n, kind = (1, 4) if a.op == "call" else (2, 9)
            require(x[:n] == y[:n] == (b"\xe8" if n == 1 else b"\xff\x15") and
                    x[n:] == bytes(4) and len(y) == n+4, "call operand")
            r = fields.get(s+n)
            require(r and (r["kind"], r["addend"], r["value"]) == (kind, -4, 0), "call RELA")
            addr = destination(target, AGENT_HASH, t+n)
            require(addr in CALLS and CALLS[addr][0] in symbol(r), "call destination")
            if a.op == "call":
                # The two Token drops have the same basename. Only the
                # temporary drop is defined by section in this object.
                if symbol(r) == "_Unwind_Resume":
                    require(addr == 0x63f0a50, "unwind PLT")
                elif "48drop_in_place" in symbol(r):
                    require(addr == (0x14c5020 if r["section"] else 0x1538a50), "Token drop copy")
                else:
                    require(addr == 0x14c5390, "vector drop")
            else:
                require(0x64df480 <= addr <= 0x64e0150, "indirect cell")
            expected = handler(src_sites, a)
            if expected and expected[0]:
                pad, action = expected
                require(pad in paired, "source landing pad")
                expected = paired[pad], action
            require(handler(dst_sites, b) == expected, "exception edge")
            calls.append((s+n, t, addr, expected))
        elif a.op in ("jmp", "jcc"):
            require(a.target in paired and paired[a.target] == b.target and
                    a.imm_at == b.imm_at and x[:a.imm_at] == y[:b.imm_at], "branch edge")
            branches += 1
        elif s == 0x408:
            require(a.op == "nop" and t == 0x40e and a.next == b.next == 0x410 and
                    x == bytes.fromhex("0f1f840000000000") and y == b"\x66\x90", "loop padding")
        else:
            require(x == y, f"fixed instruction +{s:#x}")
    require(len(calls) == 27 and branches == 16 and len(rels) == 26 and
            {p for p, *_ in calls} == fields.keys() and
            {addr for _, _, addr, _ in calls} == CALLS.keys(), "edge coverage")
    return sorted(calls, key=lambda row: row[1])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--links", action="store_true", help="also check both standard ThinLTO objects")
    args = parser.parse_args()
    saved = json.loads((HERE / "negative.json").read_bytes())
    d = saved["standard"]["agent"]
    require(saved["target_sha256"] == SHA and d["start"] == AGENT_HASH, "target")
    image = model.load_image(expected=SHA)
    print("Linux x86-64 node #115", SHA)
    require(image.exact_fde(AGENT_HASH) == (AGENT_HASH, 0x14cef8c), "Agent FDE")
    _, fdes = model.eh_frame_records(image.blob, image.sections)
    ptr, = [f["lsda"] for f in fdes if f["start"] == AGENT_HASH]
    require(ptr == d["lsda_address"], "LSDA owner")
    source, rels = bytes.fromhex(d["source_hex"]), d["relocations"]
    target = read(image, AGENT_HASH, 1068)
    src_table = bytes.fromhex(d["source_lsda"])
    dst_table = read(image, ptr, 104)
    require(target.hex() == d["target_hex"] and dst_table.hex() == d["target_lsda"], "ELF bytes")
    if args.links:
        for i in ("1", "2"):
            funcs, _ = definitions(BUILD / i)
            (obj, section, size), = [v for k in funcs if "typed..Agent" in k and "11struct_hash" in k
                                     for v in funcs[k]]
            require(size == 1068 and obj.bytes(section) == source and relocations(obj, section) == rels and
                    obj.bytes(".gcc_except_table." + section[6:]) == src_table, "standard object")
            print("Standard link", i, "reproduced code, RELA and LSDA")
    result = byte_progress.compare(source, target, rels)
    require(result == d["comparison"] and not result["relocation_qualified"], "retain negative comparison")
    print("0x14ceb60..0x14cef8c", result["raw_equal_bytes"], "raw matches,",
          len(result["non_relocation_difference_offsets"]), "fixed differences, unqualified")
    ss, ts = [decode_lsda(blob, ptr, ptr)["call_sites"] for blob in (src_table, dst_table)]
    require((ss, ts) == (d["source_sites"], d["target_sites"]) and
            (len(ss), len(ts)) == (15, 17), "LSDA tables")
    slots = image.relative()
    require(model.glob_dat_names(image).get(0x64df508) == "memcpy", "memcpy import")
    resume(image)
    for addr, (name, start, end) in CALLS.items():
        if start is not None:
            require((addr == start or slots.get(addr) == start) and
                    image.exact_fde(start) == (start, end), "callee FDE")
            print(name, hex(start), hex(end), edge(image, start)["sha256"])
    calls = compare_paths(source, target, rels, ss, ts)
    print("223/224 instructions, 16 paired branches, 26/27 calls, 15/17 LSDA ranges")
    instructions = decode(target)
    for field, site, addr, landing in calls:
        pad = "absent" if landing is None else f"+{landing[0]:#x} action {landing[1]}"
        print(f"RELA +{field:#x} -> call +{site:#x} {addr:#x} {CALLS[addr][0]} {pad}")
        wrong = bytearray(target)
        wrong[instructions[site].next-4] ^= 1
        reject(compare_paths, source, wrong, rels, ss, ts)
    for i in range(len(ts)):
        altered = [dict(row) for row in ts]
        altered[i]["action"] ^= 1
        reject(compare_paths, source, target, rels, ss, altered)
        altered[i] = dict(ts[i], landing_pad=hex(int(ts[i]["landing_pad"], 16)+1))
        reject(compare_paths, source, target, rels, ss, altered)
    for offset in (0x3a6, 0x3cb, 0x40e, 0x414):
        wrong = bytearray(target)
        wrong[offset] ^= 0x26 if offset == 0x40e else 1  # change the NOP prefix to REX
        reject(compare_paths, source, wrong, rels, ss, ts)
    print("Rejected 27 call operand, 17 LSDA action, 17 landing pad and 4 cleanup instruction mutations")


if __name__ == "__main__":
    main()
