"""Validate the point read, async error, RPC write and release bindings of RE-009 #3910."""
import argparse
from bisect import bisect_right
from unittest.mock import patch
import json
import struct

import bindings
import constants
import unwind as emitted

from bindings import (
    CS, DYNAMIC, GROUP, HERE, LOOKUP, POLL, ROUTES, SHA, WINDOWS, X86_OP_IMM,
    contract, edge, metadata, predict, prior, read, require, sha, sibling, slot, sources, word,
)


def exception_table(addr, start, extent):
    """Parse Rust's call-site ranges. Every nonzero landing must be an instruction."""
    header = read(addr, 5)
    if header[:2] == b"\xff\x9b":
        off, size = 5, 3+header[2]
    else:
        require(header[:2] == b"\xff\xff", "unknown LSDA encoding")
        off, size = 4, 4+header[3]
    require(header[off-2] == 1 and header[off-1] < 128, "call-site table encoding")
    limit = off+header[off-1]
    data = read(addr, size)

    def uleb():
        nonlocal off
        value = shift = 0
        while True:
            require(off < limit and shift < 32, "bad LEB")
            part = data[off]
            off += 1
            value |= (part & 127) << shift
            if part < 128:
                return value
            shift += 7

    starts = {a-start for a, _, _, _ in CS.disasm_lite(read(start, extent), start)}
    rows = []
    while off < limit:
        a, n, landing, action = (uleb() for _ in range(4))
        require(a+n <= extent and (not landing or landing in starts), "call-site landing")
        rows.append([a, n, landing, action])
    require(off == limit and any(r[2] for r in rows), "no landing pads")
    return data, rows


def unwind(start, n, obj):
    pos = prior.FDE[start]
    f = read(pos, word(read(pos, 4), 0)+4)
    require(pos+8+word(f, 8) == start and word(f, 12) == n, "indexed FDE range")
    c = pos+4-word(f, 4)
    cie = read(c, word(read(c, 4), 0)+4)
    addr, rows, lsda = 0, [], b""
    if f[16]:
        require(f[16] == 4 and cie[9:14] == b"zPLR\0", "CIE encoding")
        require(c+19+word(cie, 19) == 0x64efa28 and
                DYNAMIC[0x64efa28] == ("relative", 0x5cad7b0), "personality")
        addr = pos+17+word(f, 17)
        lsda, rows = exception_table(addr, start, n)
    else:
        require(start == LOOKUP and cie[9:12] == b"zR\0", "unexpected plain CIE")
    result = dict(fde=hex(pos), cie=hex(c), exception_table=hex(addr), call_sites=rows,
                  target_fde_sha256=sha(f), target_lsda_sha256=sha(lsda),
                  compared_object=obj is not None)
    source = bytes.fromhex(obj["fde"])
    require(len(source) == len(f) and source[12:17] == f[12:17]
            and source[17+f[16]:] == f[17+f[16]:], "CFI")
    raw_cie = bytes.fromhex(obj["cie"])
    raw_lsda = bytes.fromhex(obj["lsda"])
    require((cie[:19]+bytes(4)+cie[23:] if addr else cie) == raw_cie, "CIE")
    require(raw_lsda.startswith(lsda) and raw_lsda[len(lsda):] == bytes(len(raw_lsda)-len(lsda))
            and (not addr or raw_lsda == read(addr, len(raw_lsda))), "LSDA")
    for block, at in [(f, pos), (cie, c), (raw_lsda, addr)]:
        for i in range(len(block)):
            bad = bytearray(block)
            bad[i] ^= 1
            require(bad != read(at, len(block)), "accepted unwind mutation")
    return dict(**result, compared_lsda_bytes=len(raw_lsda))


def controls(placed, target, start, refs):
    missing = [r["offset"] for r in refs if r["base"] is None]
    mask = {off+i for off in missing for i in range(4)}

    def equal(body):
        return len(body) == len(target) and all(b == target[i] or i in mask
                                                for i, b in enumerate(body))

    require(equal(placed) and not equal(placed[:-1])
            and not equal(read(start+1, len(target))), "placement or boundary")
    for i in range(len(placed)):
        bad = bytearray(placed)
        bad[i] ^= 1
        require(equal(bad) == (i in mask), "bad byte mask")
    for ref in refs:
        if ref["base"] is not None:
            i = ref["offset"]
            bad = bytearray(placed)
            struct.pack_into("<i", bad, i, word(bad, i)+1)
            require(not equal(bad), "accepted shifted binding")
    return missing


def canonical(a):
    """Compare full functions at a common base, preserving each external destination."""
    src = read(a, prior.extent(a))
    out = bytearray(src)
    edges = []
    for i in CS.disasm(src, a):
        if i.mnemonic in ("call", "jmp") and i.operands[0].type == X86_OP_IMM and i.imm_size == 4:
            pos = i.address-a+i.imm_offset
        elif "rip" in i.op_str and i.disp_size == 4:
            pos = i.address-a+i.disp_offset
        else:
            continue
        dest = a+pos+4+word(src, pos)
        if not a <= dest < a+len(src):
            edges.append([pos, dest])
            out[pos:pos+4] = bytes(4)
    return bytes(out), edges


def sidecar():
    """A Route<8> layout twin also occurs inside a 0x1b20-byte EVM database."""
    creator, drop = 0x38c2690, 0x51c3190
    kinds = [(26, 0x1ba), (27, 0x1ec), (28, 0x21e)]
    require([edge(creator, call) for _, call in kinds] == [0x3d4cbe0, 0x3d4c7c0, 0x3d4d000],
            "state router order")
    require([edge(drop, site) for site in (7, 0x13, 0x1f, 0x64, 0x70)]
            == [0x51b3580, ROUTES[0], 0x51b5bf0, ROUTES[0], 0x51b5bf0], "database cleanup")
    for a, expected in [
        (creator, {**{off-8: f"mov esi, {kind:#x}" for kind, off in kinds},
                   0x1f1: "lea rdi, [rsp + 0x2c68]", 0x23d: "lea r13, [rsp + 0x930]",
                   0x25f: "lea rdi, [rsp + 0x1238]", 0x267: "lea rsi, [rsp + 0x2c68]",
                   0x26f: "mov edx, 0x908", 0x274: "call r14", 0x2aa: "mov edx, 0x1b20"}),
        (drop, {0xc: "lea rdi, [rbx + 0x908]", 0x5d: "lea rdi, [rbx + 0x908]",
                0x18: "lea rdi, [rbx + 0x1210]", 0x24: "mov rax, qword ptr [rbx + 0x1b18]"}),
    ]:
        ins = {x-a: m+" "+op for x, _, m, op in CS.disasm_lite(sibling(a), a)}
        require(all(ins[off] == s for off, s in expected.items()), "sidecar contract")
    require(edge(creator, 0x209) == 0x3c284f0
            and edge(creator, 0x24d) == slot(("glob", "memcpy")), "second wrapper")
    print("state sidecars 26 27 28, kind 27 at +0x908, drop 0x51b2d90")


def retained_references():
    """Count possible direct uses after withholding the entire RPC constructor."""
    addresses = (0x57c58d0, 0x57c6110, 0x57c5cf0, 0x51c8060, 0x2b2be60, 0x6449510, *ROUTES)
    uses = {a: [] for a in addresses}
    sec = bindings.secs[".text"]
    base, n = sec["address"], sec["size"]
    end = GROUP+326
    code = read(base, GROUP-base)+b"\xcc"*326+read(end, base+n-end)
    for op in (b"\xe8", b"\xe9", b"\x8d"):
        offset = -1
        while True:
            offset = code.find(op, offset+1)
            if offset < 0 or offset+(6 if op == b"\x8d" else 5) > n:
                break
            if op == b"\x8d" and code[offset+1] & 0xc7 != 5:
                continue
            at = offset + (2 if op == b"\x8d" else 1)
            dst = base+at+4+word(code, at)
            if dst in uses:
                uses[dst].append(base+offset)
    sec = bindings.secs[".rela.dyn"]
    for address, _, dest in struct.iter_unpack("<QQq", read(sec["address"], sec["size"])):
        if dest in uses:
            uses[dest].append(address)
    require(uses[0x57c5cf0] == [0x51d04e1] and uses[ROUTES[0]] == [0x51c31a3, 0x51c31f4]
            and uses[0x51c8060] == [0x51c7194, 0x51c7207], "direct-use controls")
    require(uses[0x2b2be60] == [0x6449510] and 0x2b3de72 in uses[0x6449510],
            "dynamic and LEA controls")
    require(not any(uses[a] for a in (0x57c58d0, 0x57c6110, *ROUTES[1:])), "retained use")
    print("hidden constructor", hex(GROUP), "text bytes", n, "no outside use of either pair")


def candidates(predictions):
    """Find complete, relocation-aware alternatives among indexed FDEs."""
    blocks = edge(0x51cf360, 0x1181)
    require(blocks == 0x57c5cf0 and edge(0x51cf360, 0x1199) == GROUP,
            "disjoint blocks router and constructor")
    common, edges = canonical(blocks)
    require(len(common) == 1056 and len(edges) == 37, "router extent")
    # Transactions and numbers release the larger optional tree.
    tree, = {r["base"] for r in predictions[ROUTES[2]][1] if r["offset"] in (0x55, 0x87)}
    other = [[off, tree if off == 0x40e else dest] for off, dest in edges]
    routers, copies = [], {x: [] for x in ROUTES[:3]}
    for a in prior.FDE:
        n = prior.extent(a)
        if n == len(common) and read(a, 16) == common[:16]:
            if canonical(a) == (common, other):
                routers.append(a)
        elif n == 153 and read(a, 16) == predictions[ROUTES[0]][0][:16]:
            for witness, matches in copies.items():
                body, refs = predictions[witness]
                rebased = bytearray(body)
                for r in refs:
                    off = r["offset"]
                    struct.pack_into("<i", rebased, off, r["base"]+r["addend"]-a-off)
                if read(a, n) == rebased:
                    matches.append(a)
    require(sorted(routers) == [0x57c58d0, 0x57c6110], "router candidate set")
    require(sorted(copies[ROUTES[2]]) == list(ROUTES[2:]), "larger tree candidate set")
    require(copies[ROUTES[1]] == [ROUTES[1]], "blocks release uniqueness")
    require(sorted(copies[ROUTES[0]]) == [ROUTES[0], 0x51c8060]
            and edge(0x51c7130, 0x64) == edge(0x51c7130, 0xd7) == 0x51c8060,
            "other writer equivalence class")
    print("unique blocks drop", hex(ROUTES[1]), "different writer family",
          [hex(a) for a in copies[ROUTES[0]]])


def ambiguity(predictions):
    """Check the two unordered sets only after predicting every independent field."""
    candidates(predictions)
    retained_references()
    previous = metadata("node115-db-router-callers")["records"][0]
    original = {r["offset"]: r["symbol"] for r in previous["bindings"]}
    group = read(GROUP, prior.extent(GROUP))
    observations = []
    for first, second, left, right, count in [
        (0x27, 0x3c, 0x57c58d0, 0x57c6110, 37),
        (0x118, 0x127, ROUTES[2], ROUTES[3], 8),
    ]:
        require(original[first] == original[second], "compiler distinguished calls")
        src, refs = canonical(left)
        require(len(refs) == count and canonical(right) == (src, refs), "alias distinction")
        fl, fr = prior.FDE[left], prior.FDE[right]
        ln = word(read(fl, 4), 0)+4
        require(read(fl, 4) == read(fr, 4) and read(fl+21, ln-21) == read(fr+21, ln-21), "CFI pair")
        ls = [f+17+word(read(f+17, 4), 0) for f in (fl, fr)]
        require(read(ls[0], 3+read(ls[0]+2, 1)[0]) == read(ls[1], 3+read(ls[1]+2, 1)[0]), "LSDA pair")
        observed = [GROUP+off+4+word(group, off) for off in (first, second)]
        require(sorted(observed) == [left, right], "observed candidate set")
        # Swapping leaves the independent predicates true. The bytes only
        # distinguish order through the two unpredicted displacements.
        bad = bytearray(group)
        for off, dest in zip((first, second), reversed(observed)):
            struct.pack_into("<i", bad, off, dest-GROUP-off-4)
        require(bad != group and all(x == y or any(o <= i < o+4 for o in (first, second))
                                     for i, (x, y) in enumerate(zip(group, bad))), "swap control")
        observations.append(dict(offsets=[first, second], observed_only=observed,
                                 common_code_sha256=sha(src), same_destinations=count))
        print("ambiguous", hex(first), hex(second), [hex(a) for a in observed],
              count, "identical external references")
    return observations


def guarded_predictions(inputs):
    """No instruction, FDE or exception bytes from the subjects during binding."""
    # Only the search index, compiler objects and disjoint tables select spans.
    plans = emitted.plan(inputs)
    spans = []
    for a, (pos, frame, addr, table) in plans.items():
        spans.extend([(a, a+len(inputs[a][0])), (pos, pos+len(frame))])
        if addr:
            spans.append((addr, addr+len(table)))
    tables = constants.plan(inputs)
    spans.extend((a, a+len(buf)) for _, _, a, buf, _ in tables)
    spans.sort()
    starts = [a for a, _ in spans]
    ends = [b for _, b in spans]
    require(all(x <= y for x, y in zip(ends, starts[1:])), "overlapping subject spans")
    ro = bindings.secs[".rodata"]
    address, size = ro["address"], ro["size"]

    def attempt(fill):
        # A complete .rodata literal search must skip both jump tables,
        # the task label and the index field. Never load those slices here.
        cursor = address
        pool = bytearray([fill])*size
        for lo, hi in spans:
            if address <= lo < address+size:
                pool[cursor-address:lo-address] = read(cursor, lo-cursor)
                cursor = hi
        pool[cursor-address:] = read(cursor, address+size-cursor)
        hidden = bytes(pool)

        def guarded(a, n):
            if (a, n) == (address, size):
                return hidden
            i = bisect_right(starts, a+n-1)
            require(not i or ends[i-1] <= a, "a prediction read a subject range")
            return read(a, n)

        with patch.object(bindings, "read", guarded), patch.object(emitted, "read", guarded), \
                patch.object(prior, "read", guarded), patch.object(constants, "read", guarded):
            require(emitted.plan(inputs) == plans, "unguarded unwind dependency")
            require(constants.plan(inputs) == tables, "unguarded data dependency")
            slots, contracts = contract()
            sidecar()
            return {a: predict(a, raw, fields, slots, contracts)
                    for a, (raw, fields, _) in inputs.items()}

    predictions = attempt(0xcc)
    require(attempt(0) == predictions, "filler-dependent predictions")
    print("guarded", len(spans), "subject ranges", sum(b-a for a, b in spans),
          "bytes, 0xcc and 0x00 fills")
    return predictions, plans, tables


def run():
    print("RE-009 #3910 node #115", SHA)
    inputs = sources()
    predictions, plans, tables = guarded_predictions(inputs)
    records, all_bytes = [], bytearray()
    for a in WINDOWS:
        raw, fields, obj = inputs[a]
        placed, refs = predictions[a]
        target = read(a, len(raw))
        missing = controls(placed, target, a, refs)
        require(missing == ([0x27, 0x3c, 0x118, 0x127] if a == GROUP else []), "residual")
        raw_equal = sum(x == y for x, y in zip(raw, target))
        placed_equal = sum(x == y for x, y in zip(placed, target))
        mask = {r[0]+i for r in fields for i in range(4)}
        require(all(x == y or i in mask for i, (x, y) in enumerate(zip(raw, target))),
                "unmasked mismatch")
        frame = unwind(a, len(raw), obj)
        records.append(dict(start=a, end=a+len(raw), bytes=len(raw), source_offset=len(all_bytes),
                            raw_sha256=sha(raw), target_sha256=sha(target), placed_sha256=sha(placed),
                            raw_equal=raw_equal, placed_equal=placed_equal,
                            unmasked_equal=len(raw)-len(mask), fields=refs, residual=missing, unwind=frame))
        all_bytes.extend(placed)
        print(hex(a), len(raw), "raw", raw_equal, "placed", placed_equal,
              "fields", len(fields)-len(missing), "/", len(fields), "FDE", frame["fde"],
              "LSDA", frame["exception_table"], "compiler unwind", obj is not None)
    # Supplementary checks for already registered and duplicated literals.
    for owner, off, key in [(LOOKUP, 0x7c, "block"), (GROUP, 0x59, "writer")]:
        addr, = [r["base"] for r in predictions[owner][1] if r["offset"] == off]
        literal = bytes.fromhex(inputs[owner][2][key])
        require(read(addr, len(literal)) == literal, "literal validation")
    aliases = ambiguity(predictions)
    data_records, data_blob = emitted.compare(plans, inputs)
    constants_records, constants_blob = constants.compare(tables, predictions)
    totals = {k: sum(r[k] for r in records) for k in ("bytes", "raw_equal", "placed_equal")}
    fields = sum(len(r["fields"]) for r in records)
    unresolved = sum(len(r["residual"]) for r in records)
    require(totals == {"bytes": 3831, "raw_equal": 3324, "placed_equal": 3815}
            and (fields, unresolved) == (138, 4), "text totals")
    print("fields", fields-unresolved, "/", fields)
    print("PASS", totals, "residual", [hex(x) for x in records[-1]["residual"]])
    return dict(target_sha256=SHA, records=records, unordered=aliases, totals=totals,
                unwind_records=data_records, constants_records=constants_records), all_bytes, data_blob, constants_blob


if __name__ == "__main__":
    ap = argparse.ArgumentParser(allow_abbrev=False, description=__doc__)
    ap.add_argument("--record", action="store_true")
    args = ap.parse_args()
    records, blob, data_blob, constants_blob = run()
    for path, data in [(HERE/"records.json", json.dumps(records, indent=2)+"\n"),
                       (HERE/"placed.hex", blob.hex()+"\n"),
                       (HERE/"unwind.hex", data_blob.hex()+"\n"),
                       (HERE/"constants.hex", constants_blob.hex()+"\n")]:
        if args.record:
            path.write_text(data)
        else:
            require(path.read_text() == data, "stale " + path.name)

