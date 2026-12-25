"""Unregistered spot submissions, their owners, and complete compiler outputs."""
import argparse
import json
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile

from compare import (
    ALLOC, COPY, CS, ERROR, FREE, GOT, HERE, Node, PACKET, RC, RESUME, REV,
    ROOT, RUST, SHA, check, collect, helper, operands, reject, sha,
)

# Whole FDE, engine, order destructor, fee driver and call, fee placement
# wrapper and call, timing owner and call, outer caller and call, order
# maintenance and placement site, placement destructor on the two paths.
SPOT = {
    0x5187640: (1144, 0x590DA50, 0x51C7AF0, 0x54C6A10, 0x54C6C08,
                0x58DD1E0, 0x58DDAFF, 0x5617780, 0x56177C4, 0x5185480,
                0x518556C, 0x5185700, 0x518636A, 0x59487F0, 0x51B2F70),
    0x5187AC0: (1144, 0x5905CF0, 0x51C7AF0, 0x54C6C90, 0x54C6E88,
                0x58DDBC0, 0x58DE4DF, 0x5617BA0, 0x5617BE4, 0x5185200,
                0x51852EC, 0x51866A0, 0x518730A, 0x59487F0, 0x51B2F70),
    0x2D1EA60: (1013, 0x23F0A80, 0x2E02220, 0x2BECFD0, 0x2BED1E1,
                0x2D21C80, 0x2D2257B, 0x2C7E0B0, 0x2C7E0F4, 0x2D1D600,
                0x2D1D6EC, 0x2D1D880, 0x2D1E7B0, 0x2DDCBF0, 0x2DDCBF0),
}
OFFSETS = {
    32: [0x4D, 0xA7, 0xD5, 0x124, 0x17C, 0x1B9, 0x340, 0x36F, 0x3D7,
         0x3F4, 0x451, 0x459, 0x461, 0x46C, 0x474],
    1: [0x73, 0x92, 0x140, 0x15D, 0x2D0, 0x303, 0x363, 0x382, 0x3A2,
        0x3B2, 0x3CE, 0x3D6, 0x3DE, 0x3E9, 0x3F1],
}
CD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
CD.detail = True


def build(units, tests):
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as name:
        work = Path(name)
        for path in ["spot.rs", "jem.rs"]:
            shutil.copyfile(HERE / path, work / path)
        common = RC + ["--crate-name", "calls", "spot.rs"]
        if tests:
            subprocess.run(common + ["--test", "-o", "tests"], cwd=work, check=True)
            lines = subprocess.check_output(["./tests", "--test-threads=1"], cwd=work, text=True)
            check("4 passed; 0 failed" in lines, "spot tests")
            print("spot", [x for x in lines.splitlines() if x.endswith(" ... ok")])
        opts = ["--crate-type=staticlib", "-Csave-temps", "-Clto=thin",
                "-Copt-level=3", "-Crelocation-model=pic", "-Coverflow-checks=yes",
                f"-Ccodegen-units={units}"]
        subprocess.run(common + opts, cwd=work, check=True)
        owners = []
        for obj in work.glob("*calls.calls.*.rcgu.o"):
            with obj.open("rb") as f:
                if ELFFile(f).get_section_by_name(".text.submit") is not None:
                    owners.append(obj)
        check(len(owners) == 1, "one compiled spot owner")
        return collect(owners, "submit")


def disassemble(raw, a):
    instructions = list(CS.disasm_lite(raw, a))
    check(sum(n for _, n, _, _ in instructions) == len(raw), "partial decode")
    starts = {addr for addr, *_ in instructions}
    for addr, _, mnemonic, op in instructions:
        if mnemonic.startswith("j"):
            check(int(op, 16) in starts, "branch outside decoded body")
    return instructions


def callers(node, a):
    (_, _, _, driver, dsite, fee, fsite, timer, tsite, outer, osite, orders, site,
     fee_drop, order_drop) = SPOT[a]
    related = [(driver, dsite, fee), (fee, fsite, a), (timer, tsite, orders),
               (outer, osite, orders), (orders, site, a)]
    paired = a != 0x2D1EA60
    label_va = 0x91F289 if paired else 0x616AA1
    label = b"hyperliquidity_ensure_orders"
    ins = list(CD.disasm(node.body(outer), outer))
    ref, = [x for x in ins if x.mnemonic == "lea" and "rip" in x.op_str and
            x.address+x.size+x.disp == label_va]
    check(node.read(label_va, len(label), ".rodata") == label, "owner label")
    fee_body = disassemble(node.body(fee), fee)
    fee_ops = {addr: (m, op) for addr, _, m, op in fee_body}
    check(fee_ops[fsite-0x36] == ("mov", "dword ptr [rcx + 0x98], 0xfefefefe") and
          fee_ops[fsite-0x7A] == ("movabs", "rbx, 0x8000000000000000") and
          fee_ops[fsite+5] == ("cmp", "qword ptr [rsp + " + ("0x60" if paired else "0x50") + "], rbx")
          and fee_ops[fsite+10][0] == "je", "fee submission and result")
    related.append((fee, fsite+0x15, fee_drop))
    after = [(addr, m, op) for addr, _, m, op in CS.disasm_lite(node.body(orders), orders)
             if site < addr <= site+0x5C]
    slot = 0x370 if paired else 0x360
    check(any((m, op) == ("movabs", "rax, 0x8000000000000000") for _, m, op in after) and
          any((m, op) == ("cmp", f"qword ptr [rsp + {slot:#x}], rax") for _, m, op in after) and
          any((m, op) == ("mov", f"rax, qword ptr [rsp + {slot+0x38:#x}]") for _, m, op in after)
          and any(m == "mov" and "rcx*8 + 8], rax" in op for _, m, op in after),
          "placement word transfer")
    related.append((orders, site+(0x5C if paired else 0x47), order_drop))
    return dict(edges=[node.edge(*edge) for edge in related], label=label.decode(),
                label_va=label_va, instruction=ref.address, placement_word_offset=0x38)


def success(raw, a, engine_site):
    # For the two linear success blocks, check every load and store pair. A
    # register may be reused only after the value it contains has been stored.
    ins = [x for x in CD.disasm(raw, a) if x.address > engine_site]
    stack = 0x70 if a == 0x2D1EA60 else 0xA0
    out, niche = ("rcx", "r14") if stack == 0x70 else ("r14", "r12")
    branch = next(x for x in ins if x.mnemonic == "jne")
    skip = next(x for x in ins if x.mnemonic == "jle")
    hot, end = branch.operands[0].imm, skip.operands[0].imm
    before = [(x.mnemonic, x.op_str) for x in ins if x.address < hot]
    for op in [("cmp", f"qword ptr [rsp + {stack:#x}], {niche}"),
               ("mov", f"rsi, qword ptr [rsp + {stack+8:#x}]"),
               ("mov", f"rdi, qword ptr [rsp + {stack+16:#x}]"),
               ("mov", f"qword ptr [{out}], {niche}"), ("test", "rsi, rsi")]:
        check(op in before, f"error path {op}")
    moves, live, covered = [], {}, []
    for x in ins:
        if not hot <= x.address < end:
            continue
        check(x.mnemonic in ("mov", "movups"), "unexpected transfer")
        dst, src = x.operands
        if dst.type == capstone.CS_OP_REG:
            check(src.type == capstone.CS_OP_MEM and x.reg_name(src.mem.base) == "rsp" and
                  not src.mem.index and dst.reg not in live and src.size == dst.size, "load")
            live[dst.reg] = (src.mem.disp-stack, src.size, x.address)
        else:
            check(src.type == capstone.CS_OP_REG and dst.type == capstone.CS_OP_MEM and
                  x.reg_name(dst.mem.base) == out and not dst.mem.index and src.reg in live, "store")
            off, n, load = live.pop(src.reg)
            check((dst.mem.disp, dst.size, src.size) == (off, n, n), "store interval")
            moves.append(dict(load=load, store=x.address, offset=off, width=n))
            covered.extend(range(off, off+n))
    check(not live and sorted(covered) == list(range(88)), "incomplete success payload")
    return moves


def layout(a, units):
    _, engine, drop, *_ = SPOT[a]
    alloc, copy, error, free = [("_rjem_malloc", ALLOC), ("memcpy", COPY),
                                ("handle_error", ERROR), ("_rjem_sdallocx", FREE)]
    call = ("5place", engine)
    cleanup = [("UserOrder$GT", drop), ("_Unwind_Resume", RESUME)]
    if units == 32:
        return [error, alloc, copy]*2 + [call] + [free]*4 + cleanup*2
    return [alloc, copy]*2 + [call] + [free]*3 + [error]*2 + [free] + cleanup*2


def call_set(data, base, rows, sites, roles):
    source = rows is not None
    body = disassemble(data, base)
    offsets = [addr+n-4-base for addr, n, m, _ in body if m == "call"]
    check(offsets == sites and len(sites) == len(roles), "complete calls")
    if source:
        check(len(rows) == len(sites), "all source RELAs")
    for j, (off, (token, dest)) in enumerate(zip(sites, roles, strict=True)):
        kind = 9 if dest in GOT or dest == COPY else 4
        opcode = b"\xff\x15" if kind == 9 else b"\xe8"
        check(data[off-len(opcode):off] == opcode, "call form")
        word, = struct.unpack_from("<i", data, off)
        if source:
            i, typ, add, label = rows[j]
            check((i, typ, add, word) == (off, kind, -4, 0) and token in label, "compiler call")
        else:
            check(base+off+4+word == dest, "target call")
    return len(body)


def destructor(node, address, local):
    raw, rows = local
    result = helper(node, address, "UserOrder", local)
    check([x[3] for x in rows] == ["_rjem_sdallocx"]*2, "two vector deallocations")
    if len(raw) == len(node.body(address)):
        out = bytearray(raw)
        for (off, k, add, _), (expected, op) in zip(rows, [(25, b"\xff\x15"), (56, b"\xff\x25")],
                                                    strict=True):
            check((off, k, add) == (expected, 9, -4) and raw[off-2:off] == op and
                  raw[off:off+4] == bytes(4), "free RELA")
            struct.pack_into("<i", out, off, FREE+add-address-off)
        check(out == node.body(address), "placed UserOrder drop")
        result["placed"] = sha(out)
    return result


def compare(node, a, units, built, peer):
    raw, rows, frames, info = built
    n, engine, drop, *_ = SPOT[a]
    target = node.body(a)
    check(len(target) == n and len(raw) != n, "review changed extent before comparison")
    roles = layout(a, units)
    sites, source_sites = OFFSETS[units], [x[0] for x in rows]
    target_ins = call_set(target, a, None, sites, roles)
    local_ins = call_set(raw, 0, rows, source_sites, roles)
    neg = 0
    for j, off in enumerate(sites):
        altered = bytearray(target)
        altered[off] ^= 1
        reject(call_set, bytes(altered), a, None, sites, roles)
        bad = list(rows)
        bad[j] = (*bad[j][:2], 0, bad[j][3])
        reject(call_set, raw, 0, bad, source_sites, roles)
        neg += 2
    reject(call_set, raw, 0, rows[:-1], source_sites, roles)
    reject(call_set, target, a+1, None, sites, roles)
    neg += 2
    engine_site = a+sites[roles.index(("5place", engine))]-1
    check(target[engine_site-a-2:engine_site-a] == bytes.fromhex("31c9"), "zero ECX")
    moves = success(target, a, engine_site)
    for move in moves:
        altered = bytearray(target)
        altered[move["store"]-a] = 0x90
        reject(success, bytes(altered), a, engine_site)
        neg += 1
    direct = [node.edge(a, a+off-1, dest) for off, (_, dest) in zip(sites, roles, strict=True)
              if dest in (engine, drop)]
    local_drop = info[source_sites[-4]]
    check(local_drop == info[source_sites[-2]], "unwind drop copies")
    tested_drop = destructor(node, drop, local_drop)
    peer_drop = destructor(node, drop, peer[3][peer[1][-4][0]]) if units == 1 else None
    print(hex(a), f"{len(raw)}/{len(target)} bytes, {local_ins}/{target_ins} instructions",
          "extent mismatch, no aligned credit,", len(roles), "ordered calls,",
          sum(m["width"] for m in moves), "moved bytes,", neg, "controls")
    print(f"  order drop {drop:#x}", len(local_drop[0]), "/", len(node.body(drop)),
          "placed" if tested_drop.get("placed") else "extent mismatch, other build places exactly")
    return dict(start=a, end=a+n, target_fde=node.frames[a], target_sha256=sha(target),
                compiler_units=units, extent_mismatch=True, aligned_byte_comparison=None,
                source_instructions=local_ins, target_instructions=target_ins,
                target_fields=sites, expected_destinations=[d for _, d in roles],
                direct=direct, callers=callers(node, a), moves=moves, controls=neg,
                order_drop=tested_drop, other_order_drop=peer_drop,
                engine_boundary=helper(node, engine, "place", info[source_sites[roles.index(("5place", engine))]]))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--write", action="store_true")
    opt = p.parse_args()
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip()
    check(RUST in version and "host: x86_64-unknown-linux-gnu" in version, "toolchain")
    print("RE-006 #3915", SHA, REV, version, "Python", sys.version.split()[0], "Capstone", capstone.__version__)
    print("python3 -B", PACKET+"/spot.py", "--write" if opt.write else "(check mode)")
    node = Node()
    runs, summary = {}, {}
    for n in [32, 1]:
        current = build(n, n == 32)
        check(current == build(n, False), "clean builds differ")
        raw, rows, frames, _ = current
        print("two clean ThinLTO builds agree", n, "CGUs", len(raw), sha(raw))
        runs[n] = current
        summary[n] = dict(raw=raw.hex(), sha256=sha(raw), relocations=operands(rows),
                          cie=frames[0].hex(), fde=frames[1].hex(), lsda=frames[2].hex())
    comparisons = [compare(node, a, 1 if a == 0x2D1EA60 else 32,
                           runs[1 if a == 0x2D1EA60 else 32], runs[32]) for a in SPOT]
    data = dict(target=SHA, base=REV, builds=summary, comparisons=comparisons)
    payload = (json.dumps(data, indent=1)+"\n").encode()
    path = HERE/"spot.json"
    if opt.write:
        path.write_bytes(payload)
    check(payload == path.read_bytes(), "spot evidence changed")
    print("3 complete extent mismatches, no registration")


if __name__ == "__main__":
    main()
