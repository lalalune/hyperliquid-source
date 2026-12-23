#!/usr/bin/env python3
"""RE-011 #3918. Compare the complete 0811 callback and its unwind routes."""
import io
import json
import struct
import sys

import capstone as cs
from capstone import x86_const as x
from elftools.elf.elffile import ELFFile

from build import build, inputs, sha
from prepare import ROOT, PACKET

sys.path.insert(0, str(ROOT / "tools"))
from unwind_compare_115 import parse_lsda

if not __debug__:
    raise SystemExit("Use Python without -O")

BASE = "724f3d16415d4a506ae8443035b59711a1751aa5"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x38e5d00, 0x38e64ac
FDE, LSDA = 0x121fb90, 0x2d141c
RINGS = {308: (0x4556410, 0xed0598), 284: (0x455b7b0, 0xed0f68)}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True

# Symbol hypotheses from batch 6, BOLE user reply and the observed cleanup paths.
# Tuple entries name the GOT address and its required R_X86_64_RELATIVE addend.
BIND = {
    "decode_user_u64": 0x3897020,
    "alloy_sol_types..errors..Error": 0x38f9750,
    "malloc": (0x64df480, 0x6355830),
    "sdallocx": (0x64df4a0, 0x635de30),
    "6errors8describe": 0x46de430,
    "drop_in_place$LT$errors..NodeError": 0x3d57b80,
    "Lending4user": (0x64e6498, 0x369a210),
    "From$LT$errors..NodeError": (0x64e9570, 0x3d4eb60),
    "7amounts": 0x46df170,
    "bytes..bytes..Bytes": (0x64df948, 0x161cc70),
    "raw_vec12handle_error": (0x64df498, 0x141e264),
    "_Unwind_Resume": 0x63f0a50,
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "rust_panic_cleanup": (0x64dfe88, 0x5bb19f0),
    "GLOBAL_PANIC_COUNT": (0x64dfe90, 0x6500090),
    "LOCAL_PANIC_COUNT": -0x460,
    "argument_summary": (0x64e0b20, 0x1560a40),
    "panic_message": 0x452a890,
    "core..any..Any": 0x38fec20,
}


def image():
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert sha(data) == SHA
    elf = ELFFile(io.BytesIO(data))
    assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
    sections = {s.name: s for s in elf.iter_sections()}

    def read(section, va, n):
        s = sections[section]
        rel = va - s["sh_addr"]
        assert 0 <= rel and rel + n <= s["sh_size"]
        start = s["sh_offset"] + rel
        return data[start:start+n]

    rels = {slot: add for slot, kind, add in struct.iter_unpack("<QQq", sections[".rela.dyn"].data()) if kind == 8}
    assert read(".data.rel.ro", 0x646e720, 24) == (0x811).to_bytes(20, "big") + bytes(4)
    assert [rels[p] for p in (0x646e718, 0x646e738, 0x646e758)] == [0x38e3cf0, START, 0x38e64b0]
    hdr = sections[".eh_frame_hdr"]
    base, raw = hdr["sh_addr"], hdr.data()
    assert raw[:4] == bytes.fromhex("011b033b")
    assert len(raw) == 12 + struct.unpack_from("<I", raw, 8)[0]*8
    entries = {base+a: base+b for a,b in struct.iter_unpack("<ii", raw[12:])}
    frames = {}
    for n, (pc, at) in [(END-START, (START,FDE)), *RINGS.items()]:
        assert entries[pc] == at
        length, back, delta, span = struct.unpack("<IIiI", read(".eh_frame", at, 16))
        assert at + 8 + delta == pc and span == n
        frames[pc] = read(".eh_frame", at, length+4).hex()
        if pc == START:
            assert at+4-back == 0x103d604
            size, lp = struct.unpack("<Bi", read(".eh_frame", at+16, 5))
            assert size == 4 and at+17+lp == LSDA
    assert sections[".text"]["sh_addr"] - sections[".text"]["sh_offset"] == 4096
    return (read(".text", START, END-START), read(".gcc_except_table", LSDA, 96),
            {n:read(".text", a, n) for n,(a,_) in RINGS.items()}, rels, frames)


def decode(body):
    code = list(MD.disasm(body, START))
    boundaries = {i.address for i in code}
    assert code[-1].address + code[-1].size == START + len(body)
    for i in code:
        if i.group(cs.CS_GRP_JUMP):
            assert i.operands[0].type == x.X86_OP_IMM and i.operands[0].imm in boundaries
    return code


def edges(code):
    result = []
    for i in code:
        if i.mnemonic == "call" and i.operands[0].type == x.X86_OP_IMM:
            result.append(("direct", i.operands[0].imm))
        elif i.mnemonic == "call" and i.op_str == "qword ptr [rax + 0x20]":
            result.append(("vtable", 32))
        else:
            for op in i.operands:
                if op.type == x.X86_OP_MEM and op.mem.base == x.X86_REG_RIP:
                    result.append((i.mnemonic, i.address+i.size+i.disp))
                elif op.type == x.X86_OP_MEM and op.mem.segment == x.X86_REG_FS:
                    result.append(("TLS", i.disp))
    assert len(result) == 35
    return result


def place(row, rings, rels):
    raw = bytes.fromhex(row["text"])
    placed, code = bytearray(raw), decode(raw)
    bound = {}
    for name, hexbody in row["rings"].items():
        b = bytes.fromhex(hexbody)
        assert b == rings[len(b)] and "binary_search_by" in name
        bound[name] = RINGS[len(b)][0]
    assert set(bound.values()) == {a for a,_ in RINGS.values()}
    fields = []
    for off, kind, add, name in row["fields"]:
        i, = [i for i in code if i.address <= START+off and START+off+4 <= i.address+i.size]
        if name in bound:
            val = bound[name]
            label = f"binary_search_by_{val:x}"
        else:
            (label, val), = [(k,v) for k,v in BIND.items() if k in name]
        assert raw[off:off+4] == bytes(4) and placed[off:off+4] == bytes(4)
        if kind == 23:
            assert val == -0x460 and add in (0, 8)
            assert any(op.type == x.X86_OP_MEM and op.mem.segment == x.X86_REG_FS for op in i.operands)
            value = val + add
        else:
            assert add == -4 and kind in (4, 9)
            if kind == 9:
                slot, destination = val
                assert rels[slot] == destination
            else:
                assert type(val) is int and i.mnemonic == "call"
                slot = val
            value = slot + add - START - off
        offset, size = (i.imm_offset, i.imm_size) if kind == 4 else (i.disp_offset, i.disp_size)
        assert size == 4 and i.address + offset == START + off
        struct.pack_into("<i", placed, off, value)
        fields.append([off,kind,add,label,val,value])
    assert len(fields) == 34
    return bytes(placed), fields


def routes(code, blob):
    table = parse_lsda(blob, 0, len(blob), lambda at, v: v)
    assert table["types"] == (0,) and table["filters"] == {3:(1,), 1:(-1,)}
    calls = [i for i in code if i.mnemonic == "call"]
    assert len(calls) == 32
    starts = {i.address - START for i in code}
    pads = {p for _,_,p,_ in table["sites"] if p}
    first = min(pads)
    trap, = [i for i in code if i.mnemonic == "ud2"]
    assert first == trap.address + trap.size - START
    # Express destinations relative to the first cleanup, but preserve raw rows too.
    signature = [None]*len(calls)
    last = 0
    for start, length, pad, action in table["sites"]:
        assert start in starts and start+length in starts and pad in starts
        assert last <= start and length > 0
        last = start+length
        members = [n for n,i in enumerate(calls) if start <= i.address-START < last]
        assert members
        for n in members:
            i = calls[n]
            assert i.address+i.size-START <= last
            signature[n] = (pad-first if pad else None, action)
    return dict(rows=table["sites"], calls=[hex(c.address) for c in calls], signature=signature,
                cleanup=first, lsda_hex=blob.hex(), parsed_length=len(table["raw"]))


def check_drops(code, route):
    calls = [i for i,ins in enumerate(code) if ins.mnemonic == "call"]
    slots = []
    for builder, drop, tag, nested in [(3,23,0xfa,25), (5,21,0xf1,22)]:
        b, d = calls[builder], calls[drop]
        write, arg = code[b-5], code[b-2]
        assert write.mnemonic == "mov" and write.operands[1].imm == tag
        assert write.operands[0].size == 2
        assert arg.mnemonic == "lea" and arg.operands[0].reg == x.X86_REG_RSI
        slot = arg.disp
        for ins in [write,arg,code[d-1]]:
            mem, = [o.mem for o in ins.operands if o.type == x.X86_OP_MEM]
            assert mem.base == x.X86_REG_RSP and not mem.index and mem.disp == slot
        assert code[d-1].mnemonic == "lea" and code[d-1].operands[0].reg == x.X86_REG_RDI
        assert code[d-2].op_str == "rbx, rax"
        offset = START + route["cleanup"]
        assert route["signature"][builder] == (code[d-2].address-offset,0)
        assert route["signature"][drop] == (code[calls[nested]].address-offset,1)
        slots.append(slot)
    assert slots[0] == slots[1]
    assert code[calls[21]+1].operands[0].imm == code[calls[23]+1].address
    assert code[calls[23]+1].op_str == "rdi, rbx" and code[calls[24]].operands[0].imm == 0x63f0a50
    # The two jumps out of the catch handler both enter the 13-byte message allocation.
    exit_pc = code[calls[2]-1].address
    assert code[calls[2]-1].op_str == "edi, 0xd"
    exits = [i for i in code if i.address >= offset and i.group(cs.CS_GRP_JUMP) and i.operands[0].imm < offset]
    assert [i.mnemonic for i in exits] == ["je","jmp"]
    assert all(i.operands[0].imm == exit_pc for i in exits)
    return {"error_slot":slot,"invalid_input":hex(exit_pc)}


def differences(a,b):
    assert len(a) == len(b)
    return [i for i,(x,y) in enumerate(zip(a,b)) if x != y]


def flip(b, index):
    return b[:index] + bytes([b[index] ^ 1]) + b[index+1:]


def reject(fn):
    try:
        fn()
    except (AssertionError, ValueError):
        return
    raise ValueError("Corruption was accepted")


def controls(row, placed, expected, route, rings, rels):
    # Each applied rel32, GOT and TLS operand is independently observable.
    for offset, *_ in row["fields"]:
        assert edges(decode(flip(placed, offset))) != expected
    reject(lambda: place(dict(row, fields=row["fields"][:-1]), rings, rels))
    reject(lambda: place(row, rings, {**rels,0x64e6498:0x369a218}))
    for key, data in rings.items():
        reject(lambda: place(row, {**rings,key:flip(data, key-1)}, rels))
    reject(lambda: decode(placed[:-1]))
    reject(lambda: routes(decode(placed), bytes.fromhex(route["lsda_hex"])[:80]))
    for off in [34,55]:
        reject(lambda: check_drops(decode(flip(placed,route["cleanup"]+off)),route))
    # Redirect the 0xfa landing pad to the valid 0xf1 landing pad. It must fail
    # even though both pads call the same drop routine and resume unwinding.
    blob = bytes.fromhex(route["lsda_hex"])
    def pair(i):
        pad = route["rows"][i][2]
        assert 128 <= pad < 16384
        return bytes([128 | (pad & 127), pad >> 7])
    assert blob.count(pair(2)) == 1
    wrong = routes(decode(placed), blob.replace(pair(2), pair(4)))
    assert wrong["signature"] != route["signature"]
    reject(lambda: check_drops(decode(placed), wrong))
    return ["34 placed operand flips", "omitted field", "wrong user GOT addend",
            "both ring bodies flipped separately", "truncated body", "truncated LSDA",
            "two wrong error references", "wrong but valid cleanup pad"]


def disassembly(code):
    return "".join(f"{i.address:#x}  {i.bytes.hex():<30}  {i.mnemonic} {i.op_str}".rstrip() + "\n" for i in code)


def json_bytes(obj):
    return (json.dumps(obj,indent=2,sort_keys=True)+"\n").encode()


def compare(src, target_image):
    target, lsda, rings, rels, frames = target_image
    tc = decode(target)
    expected = edges(tc)
    tr = routes(tc,lsda)
    assert len(tc) == 405 and len(tr["rows"]) == 14 and tr["cleanup"] == 1757
    assert tr["calls"][4] == "0x38e6031"
    report = dict(base=BASE, target=SHA, inputs=inputs(), frames=frames, start=hex(START), end=hex(END),
                  target_sha256=sha(target), edges=expected, target_routes=tr, target_slots=check_drops(tc,tr),
                  rings={hex(RINGS[n][0]):sha(b) for n,b in rings.items()},driver=src["driver"])
    for key in ["normal","candidate"]:
        row = src[key]
        raw = bytes.fromhex(row["text"])
        placed, fields = place(row, rings, rels)
        pc = decode(placed)
        assert edges(pc) == expected and edges(decode(raw)) != expected
        assert len(raw) == len(placed) == 1974 and len(pc) == 407 and sha(raw) == row["body_sha256"]
        assert raw != target and placed != target
        route = routes(pc,bytes.fromhex(row["lsda"]))
        diff = differences(route["signature"],tr["signature"])
        assert ("nounwind" in row["attrs"]) == (key == "normal")
        assert diff == ([4] if key == "normal" else [])
        assert len(route["rows"]) == (13 if key == "normal" else 14)
        assert route["cleanup"] == 1767
        report[key] = dict(raw_sha256=sha(raw), placed_sha256=sha(placed), fields=fields,
                           instructions=len(pc), bytes=len(raw), cfa=row["cfa"], routes=route,
                           unmatched_calls=diff, slots=check_drops(pc,route), generated=row["inputs"])
        print(key, "raw and placed extent mismatch",len(raw),len(target),
              "call routes",32-len(diff),"/32, differing indices",diff)
    assert src["normal"]["text"] == src["candidate"]["text"]
    assert report["normal"]["fields"] == fields
    # Compare only the separately bounded cleanup projection, never pad the FDE.
    a,b = tr["cleanup"],route["cleanup"]
    raw_diff = differences(target[a:],raw[b:])
    placed_diff = differences(target[a:],placed[b:])
    pc_fields = [o-b for o,k,*_ in fields if o>=b and k in (4,9)]
    assert sorted(placed_diff) == sorted(pc_fields+[34,55,157,178])
    assert differences([i.mnemonic for i in tc if i.address>=START+a],
                       [i.mnemonic for i in pc if i.address>=START+b]) == []
    report["cleanup"] = dict(length=len(target)-a,raw_diff=raw_diff,placed_diff=placed_diff,
                             pc_relative=pc_fields,error_slot=[34,55],local_jumps=[157,178])
    report["lsda_differing_offsets"] = differences(lsda,bytes.fromhex(row["lsda"]))
    assert len(report["lsda_differing_offsets"]) == 28
    report["controls"] = controls(row,placed,expected,route,rings,rels)
    print("cleanup 207 bytes, differing offsets before and after placement",len(raw_diff),len(placed_diff))
    print("ring search witnesses 308/308 and 284/284 raw, no new credit")
    print("rejected",", ".join(report["controls"]))
    rel = PACKET.relative_to(ROOT).as_posix()
    candidate = dict(id="node115-evm-i3918-lending-38e5d00", component="evm",target="node115",
                     label="HyperEVM 0x0811 user lending position callback (unmatched extent)",
                     start=START,end=END,target_body_sha256=sha(target),
                     source=dict(path=rel+"/body.bin",encoding="binary",offset=0,length=len(raw),body_sha256=sha(raw)),
                     source_kind="first-party clean-room rebuild",
                     boundary_basis="Complete #115 FDE 0x121fb90 vs Rust lending_position STT_FUNC and FDE",
                     evidence=rel+"/records.json",relocations=None,comparison_mode="extent-mismatch")
    return {"records.json":json_bytes(report), "candidate.json":json_bytes(candidate),
            "body.bin":raw, "placed.bin":placed,
            "comparison.txt":("node #115\n"+disassembly(tc)+"\nRust after placement\n"+disassembly(pc)).encode()}


def main():
    assert sys.argv[1:] in ([],["--record"])
    print(PACKET.name, "#3918", BASE, SHA, flush=True)
    target = image()
    src = build()
    outputs = compare(src,target)
    if sys.argv[1:]:
        outputs["compiler.json"] = json_bytes(src)
        for name, data in outputs.items():
            (PACKET / name).write_bytes(data)
    else:
        # Retain verbatim names, but allow checkout-dependent LLVM symbol suffixes.
        archive = json.loads((PACKET/"compiler.json").read_text())
        print("Rechecking archived compiler records")
        assert compare(archive,target) == outputs
        for name, data in outputs.items():
            assert (PACKET / name).read_bytes() == data, name
    print("PASS two sequential candidate objects identical, no aligned window or gate")


if __name__ == "__main__":
    main()
