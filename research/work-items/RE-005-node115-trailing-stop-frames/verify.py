"""RE-005 #3912. Static trailingStop writer and call-frame comparison for node #115."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRETTY = HERE.with_name("RE-005-i3912-pretty-trailing-stop")
ENUM = HERE.with_name("RE-005-node115-m-action-wire-a")
sys.path.insert(0, str(ROOT/"tools"))
import action_wire_signing_digest_115 as x86
from fde_extents import uleb

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
VA = 0x46d4190
# CIE v1, zR, code alignment 1, data alignment -8, pcrel sdata4.
# Initially CFA = rsp+8 and the return address is at CFA-8.
CIE = bytes.fromhex("1400000000000000017a5200017810011b0c070890010000")
BRANCH = ("jmp", "jcc")
CALL = ("call", "calli")


def check(ok, message):
    if not ok:
        raise ValueError(message)


def decode(body):
    insns = {}
    pos = 0
    while pos < len(body):
        op = x86.decode(lambda a, n: body[a:a+n], pos)
        check(pos < op.next <= len(body), "decode extent")
        insns[pos] = op
        pos = op.next
    return insns


def frame_rows(cie, fde, frame, size):
    check(cie == CIE and frame["lsda"] is None, "CIE or LSDA")
    length, back, disp, span, aug = struct.unpack_from("<IIiIB", fde)
    check(len(fde) == length+4 == 80 and not aug, "FDE extent")
    check(frame["fde"]+4-back == frame["cie"] and
          frame["fde"]+8+disp == frame["start"] and
          frame["end"]-frame["start"] == span == size, "FDE pointers or range")
    # Only the CFI forms actually present in the three records.
    off, pc, cfa, saved = 17, 0, 8, {16: -8}
    rows = {pc: (cfa, saved.copy())}
    while off < len(fde):
        op = fde[off]
        off += 1
        if op == 0:
            continue
        if op >> 6 == 1:
            pc += op & 63
        elif op == 3:
            pc += int.from_bytes(fde[off:off+2], "little")
            off += 2
        elif op >> 6 == 2:
            saved[op & 63] = -8*fde[off]
            off += 1
        elif op == 14:
            cfa, off = uleb(fde, off, len(fde))
        else:
            raise ValueError("unsupported CFI")
        rows[pc] = (cfa, saved.copy())
    return rows


def stack(insns, rows, stops):
    """Check the CFA from code edges, including the out-of-line calls after ret."""
    check(0 in rows and rows.keys() <= insns.keys(), "CFI update inside instruction")
    states = {}
    for pc in insns:
        if pc in rows:
            current = rows[pc]
        states[pc] = current
    # Decoder numbers RBP as 5, DWARF as 6. The other five numbers coincide.
    saves = {16: -8}
    seen = {}
    pending = [(0, 8, ())]
    while pending:
        pc, depth, pushed = pending.pop()
        if pc in seen:
            check(seen[pc] == (depth, pushed), "inconsistent incoming stack")
            continue
        check(pc in insns, "edge outside instruction stream")
        seen[pc] = depth, pushed
        i = insns[pc]
        check(states[pc][0] == depth, f"CFA at +{pc}")
        check(states[pc][1] == ({16: -8} if pc < 14 else saves), "saved-register rule")
        if i.op == "push":
            depth += 8
            reg = i.a[1]
            pushed += (reg,)
            saves[6 if reg == 5 else reg] = -depth
        elif i.op == "pop":
            check(i.a == ("r", pushed[-1]), "pop order")
            pushed = pushed[:-1]
            depth -= 8
        elif i.a == ("r", x86.RSP):
            check(i.op in ("sub", "add") and i.b == ("i", 72), "stack adjustment")
            depth += 72 if i.op == "sub" else -72
        elif i.op == "ret":
            check(depth == 8 and not pushed, "return stack")
            continue
        elif i.op in CALL:
            check(depth == 128 and pushed == (5, 15, 14, 13, 12, 3), "call frame")
            if pc in stops:
                continue
        if i.op in BRANCH:
            pending.append((i.target, depth, pushed))
        if i.op != "jmp":
            pending.append((i.next, depth, pushed))
    check(seen.keys() == insns.keys(), "unvisited instruction")
    return states


def read(image, va, size):
    if isinstance(size, bool) or size < 0:
        raise ValueError("read size must be non-negative")
    pos = image.offset(va)
    return image.blob[pos:pos+size]


def target_refs(image, body, refs):
    slots = image.relative()
    for r in refs:
        k, addr = r["offset"], int(r["destination"], 16)
        check(VA+k+4+struct.unpack_from("<i", body, k)[0] == addr, "reference destination")
        if "function" in r:
            start = int(r["function"], 16)
            check(slots.get(addr, addr) == start, "call resolution")
            check(image.exact_fde(start) == (start, start+r["length"]) and
                  sha256(read(image, start, r["length"])).hexdigest() == r["sha256"], "callee body")
        elif "literal" in r:
            text = r["literal"].encode()
            check(read(image, addr, len(text)) == text, "literal")
        elif "line" in r:
            size, line, col = struct.unpack("<QII", read(image, addr+8, 16))
            check((line, col) == (r["line"], r["column"]) and
                  sha256(read(image, slots[addr], size)).hexdigest() == r["path_sha256"], "location")
        else:
            check(addr == 0x64df508 and r["external"] == "memcpy", "external")


def references(insns, body, rows, refs, target):
    uses = [i for i in insns.values() if i.op == "call" or i.rip_at is not None]
    by_pc, stops = {}, set()
    for idx, (i, row, ref) in enumerate(zip(uses, rows, refs, strict=True)):
        at = i.next - 4
        check(at == (ref if target else row)["offset"], "operand position")
        kind = {"call": 4, "lea": 2, "mov": 9, "calli": 9}[i.op]
        check((row["kind"], row["width"], row["addend"]) == (kind, 4, -4), "RELA form")
        if not target:
            check(body[at:i.next] == bytes(4), "object already placed")
        role = ref.get("helper") or ref.get("external")
        if role:
            check(role in row["symbol"], "callee role")
            if role.startswith("panic"):
                stops.add(i.va)
        by_pc[i.va] = idx
    check(len(by_pc) == 61 and len(stops) == 3, "reference count")
    check([i.va for i in insns.values() if i.op == "calli" and i.a == ("r", 14)] ==
          [1032, 1384], "memcpy register sites")
    return by_pc, stops


def operand(arg, swap):
    if not swap or not arg or arg[0] not in ("r", "m"):
        return arg
    # Only the activation paths exchange RBX (3) and R14.
    n = 2 if arg[0] == "r" else 3
    return (arg[0], *({3: 14, 14: 3}.get(r, r) for r in arg[1:n]), *arg[n:])


def paths(mode, body, code, by_pc, states):
    target, option = mode == "node", mode == "option"
    heads = {0}
    for i in code.values():
        if i.op in BRANCH:
            heads.update((i.target, i.next))
        if i.op == "ret":
            heads.add(i.next)
    check(len(heads) == 95 and heads <= code.keys(), "branch boundaries")
    labels = {addr: n for n, addr in enumerate(sorted(heads))}
    # Exact exceptions to the instruction pairing, in decimal FDE offsets.
    # The existing pct-transfer and activation-paths packets check these paths
    # separately. Here require the moves, their inputs and their CFG context.
    if target:
        special = {1080: "498b37", 1083: "4c39e6", 1135: "488b5c2418", 1140: "488b6c2410",
                   1358: "6690", 1556: "498b1f", 1604: "498b1f"}
    else:
        special = {1080: "4d3927", 1089: "488b5c2418", 1094: "488b6c2410",
                   1355: "0f1f440000", 2291 if option else 2294: "4c89e6"}
        special.update({1548: "4d8b37"} if option else {1556: "498b1f", 1604: "498b1f"})
    check(special.keys() <= code.keys(), "unpaired instruction")
    blocks = []
    for pc, i in code.items():
        if pc in labels:
            block = labels[pc]
            blocks.append([])
        raw = body[pc:i.next]
        if pc in special:
            check(raw.hex() == special[pc] and states[pc][0] == 128, "local schedule")
            continue
        if i.op in BRANCH:
            token = (i.op, i.cc, labels[i.target])
        elif pc in by_pc:
            token = (raw[:-4], by_pc[pc])
        elif block in (59, 60, 61, 62, 63, 64, 90, 91, 92):
            token = (i.op, i.width, operand(i.a, option), operand(i.b, option))
        else:
            token = raw
        blocks[-1].append((token, states[pc]))
    # Only equality reaches the out-of-line argument preparation, where
    # the rebuilt writer passes r12 (length) instead of rsi (capacity).
    check(blocks[40][0][0] == ("jcc", 4, 83) and blocks[83][-1][0] == ("jmp", None, 41),
          "full buffer edge")
    return blocks


def compare(mode, body, frame, cie, fde, rels, refs):
    code = decode(body)
    by_pc, stops = references(code, body, rels, refs, mode == "node")
    rows = frame_rows(cie, fde, frame, len(body))
    states = stack(code, rows, stops)
    counts = Counter(i.op for i in code.values())
    check(counts["jcc"] == 48 and counts["jmp"] == 35 and
          counts["call"] == 41 and counts["calli"] == 7, "control flow")
    print(mode, "bytes", len(body), "instructions", len(code), "CFI offsets", list(rows))
    print(mode, "CFA at calls", dict(Counter(states[k][0] for k, i in code.items() if i.op in CALL)))
    return paths(mode, body, code, by_pc, states)


def main():
    data = json.loads((HERE/"frames.json").read_bytes())
    earlier = json.loads((PRETTY/"census.json").read_bytes())
    report = json.loads((ENUM/"comparison.json").read_bytes())
    check(all(d["target_sha256"] == SHA for d in (data, earlier, report)), "input digest")
    old, = earlier["records"]
    refs = old["target_operands"]
    image = x86.load_image(expected=SHA)
    _, frames = x86.eh_frame_records(image.blob, image.sections)
    frame, = [f for f in frames if f["start"] == VA]
    check(frame == report["target_frame"] == old["target_frame"], "writer boundary")
    body = read(image, VA, frame["end"]-VA)
    cie, fde = read(image, frame["cie"], 24), read(image, frame["fde"], 80)
    print("Linux x86-64 node #115", SHA)
    print("Writer", hex(VA), hex(frame["end"]), sha256(body).hexdigest())
    print("CIE", hex(frame["cie"]), cie.hex())
    print("FDE", hex(frame["fde"]), fde.hex())
    check(x86.glob_dat_names(image).get(0x64df508) == "memcpy", "memcpy import")
    target_refs(image, body, refs)
    expected = compare("node", body, frame, cie, fde, report["object_relocations"], refs)
    for mode, path, prior in (("option", ENUM/"body.bin", report), ("price", PRETTY/"bodies.bin", old)):
        src, saved = path.read_bytes(), data[mode]
        check(sha256(src).hexdigest() == saved["object_sha256"], "Rust body")
        if mode == "option":
            diff = [i for i, (a, b) in enumerate(zip(src, body, strict=True)) if a != b]
            check(diff == report["raw_difference_offsets"] and len(diff) == 1133, "raw negative")
        moves = [[r["offset"], f["offset"]] for r, f in
                 zip(refs, prior["object_relocations"], strict=True) if r["offset"] != f["offset"]]
        check(moves == report["shifted_operands"] if mode == "option" else len(moves) == 18,
              "shifted operand set")
        print(mode, len(moves), "of 61 operands shifted")
        sfde = bytes.fromhex(saved["fde"])
        # The CIE distance and PC are decoded independently. Compare every other byte.
        different = [i for i, (a, b) in enumerate(zip(sfde, fde, strict=True))
                     if not 4 <= i < 12 and a != b]
        check(different == ([52] if mode == "option" else [12]), "unexpected frame delta")
        actual = compare(mode, src, saved["frame"], bytes.fromhex(saved["cie"]), sfde,
                         prior["object_relocations"], refs)
        for n, (left, right) in enumerate(zip(expected, actual, strict=True)):
            check(left == right, f"{mode} block {n}")
        print(mode, "FDE difference at", different, "all 95 regions paired")
    print("No byte credit. The 2667-byte rebuild retains 1133 raw differences.")


if __name__ == "__main__":
    main()
