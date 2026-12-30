"""Offline comparison of the three ABCI store-to-record paths on node #115."""
from pathlib import Path
import json
import sys

from relink import HERE, require, sha
from paths import ROWS, SHA, Link, calls, h, resume, u, unwind

# Store, clock, callback, stamp and row stack offsets, receiver register.
NATIVE = [
    (0x3d49a60, 0x3d49d90, 0x3d49dbb, 112, 32, "r15"),
    (0x3d48af0, 0x3d48e10, 0x3d48e40, 48, 96, "r15"),
    (0x3d49270, 0x3d49616, 0x3d49660, 32, 96, "rbx"),
]
LINKED = [
    (0x28d80, 0x290bd, 0x290e6, 128, 16, "rbx"),
    (0x27e50, 0x28193, 0x281c5, 152, 32, "rbx"),
    (0x285c0, 0x28967, 0x289a2, 176, 64, "r14"),
]
EMIT = [0x38dd130, 0x38dc850, 0x38dcca0]
PROBES = [0x27420, 0x27610, 0x27800]
NAMES = ["account", "code", "slot"]


def expect(d, pc, op):
    i = d.get(pc)
    require(i is not None and i.mnemonic+" "+i.op_str == op, (hex(pc), op))


def rip(d, pc, mnemonic):
    i = d[pc]
    require(i.mnemonic == mnemonic and "[rip + " in i.op_str, hex(pc))
    return pc+i.size+i.operands[-1].mem.disp


def decode(a, data):
    return {i.address: i for i in t.disassemble(a, data)}


def reject(check, start, code, pcs):
    for pc in pcs:
        changed = bytearray(code)
        changed[pc-start] ^= 1
        try:
            check(bytes(changed))
        except ValueError:
            continue
        raise ValueError(("accepted mutation", hex(pc)))
    print("rejected", *map(hex, pcs))


def capture(img, start):
    body = img.body(start)
    result = dict(fde=img.fdes[start], body=body.hex(), sha256=sha(body))
    if img is not t:
        fn, = [f for f in img.funcs if f.name == img.names[start] and len(f.body) == len(body)
               and h.byte_progress.compare(f.body, body, f.relocations)["relocation_qualified"]]
        result.update(symbol=fn.name, object_hex=fn.body.hex(),
                      fields=[dict(f, section_name=fn.obj.secs[f["section"]]["name"]) for f in fn.fields])
    print(hex(start), len(body), sha(body))
    return result


def stamp(data):
    d = decode(0x1629690, data)
    expect(d, 0x162969a, "mov rbx, rdi")
    expect(d, 0x1629746, "mov dword ptr [rbx], eax")
    expect(d, 0x1629748, "mov dword ptr [rbx + 4], r15d")
    expect(d, 0x162974c, "mov dword ptr [rbx + 8], ebp")


def store(img, n):
    native = img is t
    a, clock, pc, aux, row, reg = (NATIVE if native else LINKED)[n]
    caller, symbol, _, _, va, _, _, _, dep = ROWS[n]
    dest = dep if native else PROBES[n]
    if native:
        require(a == va, "native store")
    else:
        root, = img.symbols.get_symbol_by_name(symbol)
        caller = root["st_value"]
        require(NAMES[n]+"17h" in img.names[a], "linked store")
    xref, = [site for site, addr in calls(t, img, caller)[1].items() if addr == a]
    raw, ins, targets, intervals = unwind(t, img, a)
    lo, hi, pad, group = next(entry for entry in intervals if entry[0] <= clock < entry[1])
    require(pad and pad in ins and hi == pc+5 and group == [(clock, targets[clock]), (pc, dest)],
            "shared store cleanup")
    print("store edge", hex(xref), hex(a), "site", hex(lo), hex(hi), "pad", hex(pad))

    def check(code):
        d = decode(a, code)
        order = list(d)
        k = order.index(clock)
        field = reg if native else reg+" + 0x48"
        expect(d, order[k-3], f"cmp qword ptr [{field}], 0")
        expect(d, order[k-2], f"js {pc+5:#x}")
        expect(d, lo, f"lea rdi, [rsp + {aux:#x}]")
        slot = rip(d, clock, "call")
        require(slot == 0x64e0990 and t.relative[slot] == 0x1629690 if native
                else img.imports.get(slot) == "prepare", "clock")
        if native:
            if reg == "rbx":
                for x in (0x3d4944e, 0x3d49472):
                    expect(d, x, "lea rcx, [r12 + 0x48]")
                expect(d, 0x3d49481, "mov qword ptr [rsp + 0x140], rcx")
                expect(d, 0x3d495f4, "mov rbx, qword ptr [rsp + 0x140]")
            else:
                expect(d, clock-30, "lea r15, [r14 + 0x48]")
            expect(d, pc-3, "mov rdi, "+reg)
        else:
            expect(d, clock+6, f"lea rdi, [{field}]")
        j = order.index(pc)
        expect(d, order[j-2-native], f"lea rsi, [rsp + {aux:#x}]")
        expect(d, order[j-1-native], f"lea rdx, [rsp + {row:#x}]")
        expect(d, pc, "call "+hex(dest))

    code = img.body(a)
    check(code)
    reject(check, a, code, [lo-2, clock+2, pc-(9 if native else 6), pc+1])
    rec = capture(img, a)
    if not native:
        for site, kind, symbol in [(clock+2, 9, "prepare"), (pc+1, 4, img.names[dest])]:
            f, = [f for f in rec["fields"] if f["offset"] == site-a]
            require(f["kind"] == kind and f["addend"] == -4 and
                    (f["symbol"] or f["section_name"].removeprefix(".text.")) == symbol, symbol)
    rec.update(caller=caller, call=xref, clock=clock, record=pc, lsda=raw.hex(), pad=pad)
    return rec


def callback(img, n):
    native = img is t
    a = ROWS[n][-1] if native else PROBES[n]
    rec = capture(img, a)
    _, targets = calls(t, img, a)
    edges = list(targets.items())
    require(len(edges) == 9, "callback calls")
    global_pc = a+(0x160 if native else 0x155)
    d = decode(a, img.body(a))
    global_slot = rip(d, global_pc, "mov")
    if native:
        require(list(targets.values()) == [0x64e0f80, 0x64df4a0, 0x64e0020, 0x4533f40,
                                           EMIT[n], 0x14c3950, 0x1533e80, 0x14c4d00, 0x63f0a50],
                "native record destinations")
        require(global_slot == 0x64e0f88, "native flag")
        for slot, dest in [(0x64e0f80, 0x1546570), (0x64df4a0, 0x635de30),
                           (0x64e0020, 0x14c3b30), (global_slot, 0x64ffe50)]:
            require(t.relative[slot] == dest, hex(slot))
    else:
        require(["acct", "code", "slot"][n]+"_record17h" in img.names[a], "record symbol")
        names = [img.imports.get(dest) for pc, dest in edges]
        require(names == ["refresh", "sdallocx", "open_writer", None, "emit_"+NAMES[n],
                          "inner", "try_flush", "discard", None], "probe imports")
        require("Writer$u20$as$u20$core..ops..drop..Drop" in img.names[edges[3][1]], "drop")
        require(img.imports.get(global_slot) == "ENABLED", "probe flag")
    resume(img, edges[-1][1])
    rec.update(calls=edges, global_slot=global_slot)
    print("record destinations", *[hex(addr) for pc, addr in edges], "flag", hex(global_slot))

    # Exact omitted LPStart, omitted type table, ULEB, 17-byte call-site table.
    # The middle interval protects only the old writer drop. Pad installs the
    # replacement before resuming. The two other intervals have zero pads.
    lsda = img.read(img.fdes[a]["lsda"], 21)
    site = bytes.fromhex("ffff011100c9010000c90108a90300d1018c020000" if native else
                         "ffff011100bd010000bd0108a10300c50190020000")
    require(lsda == site, "record LSDA")
    rec["lsda"] = lsda.hex()
    pad = a+(0x1a9 if native else 0x1a1)
    release = edges[3][0]
    require(release == a+(0xcc if native else 0xc0), "release interval")
    moves = img.read(release+5, 44)
    require(moves == img.read(pad, 44) and pad+47 == edges[-1][0], "replacement copies")
    expect(d, pad+44, "mov rdi, rax")
    print("normal/unwind", hex(release+5), hex(pad), moves.hex())

    def check(data):
        d = decode(a, data)
        def at(x, y, op):
            expect(d, a+(x if native else y), op)

        at(0x11, 0x11, "mov r12, rdx")
        at(0x14, 0x14, "mov r15, rsi")
        at(0x17, 0x17, "mov r14, rdi")
        at(0x24, 0x1a, "mov eax, dword ptr [rsi + 8]")
        at(0x2b, 0x21, "mov rax, qword ptr [rsi]")
        at(0x33, 0x29, "lea rdi, [rsp + 0x60]")
        at(0x38, 0x2e, "lea rdx, [rsp + 0x10]")
        at(0x3d, 0x33, "mov rsi, r14")
        at(0x46, 0x3c, "xor eax, eax")
        at(0x48, 0x3e, "cmp rax, qword ptr [r14 + 0x48]")
        at(0x4c, 0x42, "mov rsi, qword ptr [rsp + 0x68]")
        at(0x51, 0x47, "jno "+hex(a+(0x77 if native else 0x64)))
        end = hex(a+(0x197 if native else 0x18f))
        if native:
            expect(d, a+0x53, "cmp rsi, r13")
            expect(d, a+0x56, "je "+end)
            expect(d, a+0x5c, "test rsi, rsi")
        else:
            expect(d, a+0x49, "test rsi, rsi")
        at(0x5f, 0x4c, ("je " if native else "jle ")+end)
        at(0x72, 0x5f, "jmp "+end)
        at(0x1a, 0x64, "movabs r13, 0x8000000000000000")
        at(0x77, 0x6e, "lea rbx, [r14 + 0x48]")
        at(0x7b, 0x72, "cmp rsi, r13")
        at(0x7e, 0x75, "je "+hex(a+(0x11c if native else 0x115)))
        at(0x89, 0x80, "mov ebp, dword ptr [rsp + 0x60]")
        at(0xfd, 0xf1, "mov dword ptr [r14 + 0x98], ebp")
        at(0x109, 0xf8, "mov byte ptr [r14 + 0xa8], "+("al" if native else "r13b"))
        at(0x115, 0x104, "mov byte ptr [r14 + 0xa9], al")
        at(0x136, 0x12a, "mov rdi, rbx")
        at(0x139, 0x12d, "mov rdx, r12")
        at(0x141, 0x136, "mov eax, dword ptr [r15 + 8]")
        at(0x145, 0x13a, "mov dword ptr [r14 + 0xa4], eax")
        at(0x14c, 0x141, "mov rax, qword ptr [r15]")
        at(0x14f, 0x144, "mov qword ptr [r14 + 0x9c], rax")
        at(0x156, 0x14b, "cmp byte ptr [r14 + 0xaa], 0")
        at(0x15e, 0x153, "je "+end)
        require(rip(d, global_pc, "mov") == global_slot, "flag slot")
        at(0x167, 0x15c, "movzx eax, byte ptr [rax]")
        at(0x16a, 0x15f, "test al, al")
        at(0x16c, 0x161, "je "+end)
        at(0x16e, 0x163, "cmp qword ptr [rbx], r13")
        at(0x171, 0x166, "je "+end)
        at(0x183, 0x17a, "test rax, rax")
        at(0x186, 0x17d, "je "+end)
        at(0x197, 0x18f, "add rsp, 0x98")
        for pc, dest in edges:
            if d[pc].size == 5:
                expect(d, pc, "call "+hex(dest))
            else:
                require(rip(d, pc, "call") == dest, "indirect call")

    check(img.body(a))
    reject(check, a, img.body(a), [a+(0x51 if native else 0x47), a+(0x7f if native else 0x76),
                                  edges[4][0]+2, a+(0x152 if native else 0x147), global_pc+3])
    return rec, moves


def compare(folder):
    path = folder/"record"
    link = Link(path)
    config = json.loads((path/"build.json").read_bytes())
    for name in ("record.rs", "linked.rs"):
        require(config["inputs"][name] == sha((path/name).read_bytes()), name)
    require((path/"record.rs").read_bytes() == (HERE/"record.rs").read_bytes(), "record source")
    print("ELF", sha(link.data))
    results = []
    for n in range(3):
        pair = []
        copies = []
        for img in [t, link]:
            s = store(img, n)
            r, moves = callback(img, n)
            copies.append(moves)
            pair.append(dict(store=s, record=r))
        require(copies[0] == copies[1], "replacement")
        results.append(pair)
    return dict(target=SHA, build=config, linked=sha(link.data), rows=results)


if __name__ == "__main__":
    t = u.Target()
    print("RE-009 #3923 ABCI record", SHA)
    stamp(t.body(0x1629690))
    reject(stamp, 0x1629690, t.body(0x1629690), [0x162974b, 0x162974e])
    first = compare(Path(sys.argv[1]))
    require(first == compare(Path(sys.argv[2])), "two links")
    out = HERE/"records.json"
    data = json.dumps(first, indent=2)+"\n"
    if "--save" in sys.argv[3:]:
        out.write_text(data, encoding="utf-8")
    require(out.read_text(encoding="utf-8") == data, "replay")
    print("two identical links, three stores and three dependencies, six unequal extents")
