"""RE-011 #3922. Static reconstruction of the retry call, table and ownership edges. MIT."""
import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-simulation-transaction"))
from check import (GOT, FREE, PANIC, COPY, RESUME, ESTIMATE, LOCK, RUSTC, check, check_slots,
                   compare, compiled, compare_frame, demangle, digest, dump, libraries, objects, unwind)

BIN, DOC = HERE / "bodies.bin", HERE / "records.json"
RETRY, RUN, TABLE = 0x2a05ac0, 0x2962aa0, 0x603028
ACCOUNT, LOGS, LOG = 0x29ec970, 0x29f0d70, 0x2309a30
STATE, STORAGE, BOX, EXEC, ARC = 0x29e7050, 0x29e7250, 0x29e19a0, 0x29f0370, 0x64e4fa8
SLOTS = {**GOT, ARC: ("alloc::sync::Arc<T,A>::drop_slow", 0x5bde820)}
ROLES = {ACCOUNT: "drop_in_place<revm_state::Account>",
         LOGS: "drop_in_place<alloc::vec::Vec<alloy_primitives::log::Log>>",
         LOG: "drop_in_place<alloy_primitives::log::Log>",
         STATE: "HashMap<alloy_primitives::bits::address::Address,revm_state::Account,",
         STORAGE: ",revm_state::EvmStorageSlot,",
         BOX: "drop_in_place<core::option::Option<alloc::boxed::Box<revm_state::account_info::AccountInfo>>>",
         EXEC: "drop_in_place<revm_context_interface::result::ExecutionResult>",
         RUN: "retry::run", RETRY: "retry::retry"}
EDGES = {
    ACCOUNT: [ARC, FREE, ARC, FREE, FREE, RESUME, STORAGE, BOX, RESUME, PANIC],
    LOGS: [FREE, FREE, LOG, FREE, RESUME, PANIC], LOG: [FREE],
    STATE: [ACCOUNT, FREE], STORAGE: [FREE], BOX: [ARC, FREE, FREE, RESUME],
}
LABELS = {ACCOUNT: "REVM Account drop", LOGS: "Alloy Vec<Log> drop"}
ROOT_EDGES = [RUN, COPY, TABLE, FREE, EXEC, FREE, FREE, FREE, ACCOUNT, FREE, FREE, LOGS, EXEC,
              STATE, LOG, PANIC, LOG, FREE, STATE, RESUME, PANIC, PANIC]
CALLS = {RETRY: [0x2a07eba, 0x2a0807a], ACCOUNT: [0x2a08779, 0x2a08fc9, 0x2a092f9],
         LOGS: [0x2a0884f, 0x2a0926a, 0x2a0971d, 0x2a09729]}


def functions(path):
    result = {}
    for f in objects([path]):
        symbol = demangle(f[1][0])
        for a, pattern in ROLES.items():
            if pattern in symbol:
                check(a not in result, f"duplicate {pattern}")
                result[a] = f
    check(result.keys() == ROLES.keys(), "missing symbol")
    return result


def reference(obj, index, funcs):
    name, _, section, value, _ = obj.syms[index]
    symbol = demangle(obj.symbol(index))
    if section:
        if "switch.table" in symbol:
            data = obj.section(section)[value:]
            check(len(data) == 48 and not obj.relocations(section), "constant table")
            return TABLE, data
        a, = [a for a, f in funcs.items() if (section, value) == f[2:4]]
        return a, None
    if symbol == "_Unwind_Resume":
        return RESUME, None
    a, = [slot for slot, (n, _) in SLOTS.items() if n == symbol]
    return a, None


def inspect_root(funcs):
    obj, _, sec, pos, size = funcs[RETRY]
    body, mask = obj.body(sec, pos, size)
    fields, table = [], None
    for off, width in mask:
        kind, index, add = obj.relocations(sec)[pos+off]
        ref, data = reference(obj, index, funcs)
        check(width == 4 and add == -4 and kind == (2 if ref == TABLE else 9 if ref in SLOTS else 4),
              "retry reference")
        if ref == TABLE:
            check(table is None, "multiple tables")
            table = data
        fields.append(dict(offset=off, kind=kind, addend=add, reference=ref))
    check(table is not None, "no table")
    return dict(size=size, sha256=digest(body), fields=fields, table=table.hex()), body


def compile_once(cache, deps, control=None):
    with tempfile.TemporaryDirectory(dir=cache) as tmp:
        folder = Path(tmp)
        src = (HERE / "retry.rs").read_text()
        if control == "table":
            src = src.replace("Memory(u64),\n    MemoryLimit(u64)", "MemoryLimit(u64),\n    Memory(u64)")
        elif control == "allocator":
            src = src.replace("#[global_allocator]", "")
        (folder / "retry.rs").write_text(src)
        subprocess.run([*RUSTC, *deps, "--crate-type=rlib", "--emit=obj", "-Ccodegen-units=1",
                        "-Cllvm-args=-inline-threshold=400", "retry.rs"], cwd=folder, check=True)
        path = folder / "retry.o"
        if control:
            # Inspect just the two owned payloads and the six-way switch.
            sizes, table = {}, None
            for obj, names, sec, pos, n in objects([path]):
                name = demangle(names[0])
                for a in LABELS:
                    if ROLES[a] in name:
                        body, _ = obj.body(sec, pos, n)
                        sizes[hex(a)] = dict(size=n, sha256=digest(body))
                if name == ROLES[RETRY]:
                    for _, index, _ in obj.relocations(sec).values():
                        if "switch.table" in obj.symbol(index):
                            section, value = obj.syms[index][2:4]
                            table = obj.section(section)[value:]
            check(len(sizes) == 2 and table is not None, "control shape")
            return dict(drops=sizes, table=table.hex())
        funcs = functions(path)
    rows, blob = [], bytearray()
    for a, expected in EDGES.items():
        obj, _, sec, pos, _ = funcs[a]
        row, body = compiled(funcs[a], a)
        for field, to in zip(row["relocations"], expected, strict=True):
            idx = obj.relocations(sec)[pos+field["offset"]][1]
            check(reference(obj, idx, funcs) == (to, None), "compiler callee")
        row["source_offset"] = len(blob)
        blob.extend(body)
        rows.append(row)
    candidate, body = inspect_root(funcs)
    candidate["source_offset"] = len(blob)
    blob.extend(body)
    obj, _, sec, pos, n = funcs[EXEC]
    candidate["execution_drop"] = dict(size=n, sha256=digest(obj.body(sec, pos, n)[0]))
    return json.loads(dump(dict(records=rows, retry=candidate))), bytes(blob)


def static(image):
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    def code(a):
        n = image.fdes[a]["end"]-a
        insns = list(cs.disasm(image.body(a, n), a))
        check(sum(i.size for i in insns) == n, "incomplete disassembly")
        return insns
    sites = {}
    for a in (RETRY, ESTIMATE):
        here, edges = {}, []
        for ins in code(a):
            here[ins.address] = f"{ins.mnemonic} {ins.op_str}"
            if ins.mnemonic == "call" and ins.operands[0].type == X86_OP_IMM:
                edges.append((ins.address, ins.operands[0].imm))
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    ref = ins.address + ins.size + op.mem.disp
                    edges.append((ins.address, ref))
        if a == RETRY:
            check([ref for _, ref in edges] == ROOT_EDGES, "retry target graph")
            facts = {
                0x2a05ade: "mov r13, qword ptr [r8 + 0xd8]", 0x2a05ae5: "mov qword ptr [r8 + 0xd8], rdx",
                0x2a05b66: "mov edx, 0xa0", 0x2a05ba1: "cmp qword ptr [rsp + 0x10], 0",
                0x2a05bd2: "mov qword ptr [rbx + 0x10], 0x11", 0x2a05bda: "mov qword ptr [rbx + 0x18], r13",
                0x2a05bde: "mov byte ptr [rbx], 0xf", 0x2a05c0f: "cmp rax, 0xb",
                0x2a05c13: "je 0x2a05ca4", 0x2a05c22: "movzx eax, dil",
                0x2a05c2d: "mov r12, qword ptr [rcx + rax*8]", 0x2a05c53: "call qword ptr [rax + 0x20]",
                0x2a05c81: "mov qword ptr [rbx + 0x10], 0x16", 0x2a05ca4: "mov r12d, 2",
                0x2a05cb9: "mov r12d, 0x17", 0x2a05d10: "add r14, 0x50",
                0x2a05dec: "imul rax, rcx, 0xa8",
            }
            for address, text in facts.items():
                check(here[address] == text, f"instruction {address:#x} {here[address]}")
            sites["instructions"] = {hex(k): v for k, v in facts.items()}
            sites["edges"] = edges
        else:
            for dest, addresses in CALLS.items():
                check([p for p, t in edges if t == dest] == addresses, "estimate caller")
            check((0x2a08389, TABLE) in edges, "second switch")
            sites["estimate"] = {hex(k): v for k, v in CALLS.items()}
    return sites


def bind(row, code, symbols):
    for field, expected in zip(row["relocations"], EDGES[row["start"]], strict=True):
        off = field["offset"]
        ref = row["start"] + off + 4 + struct.unpack_from("<i", code, off)[0]
        check(ref == expected, "redirect")
        if ref in SLOTS:
            symbol, dest = SLOTS[ref]
            kind = 9
        else:
            symbol, dest = ("_Unwind_Resume" if ref == RESUME else symbols[ref]), ref
            kind = 4
        check((field["kind"], field["addend"], field["symbol"]) == (kind, -4, symbol), "symbol")
        field.update(reference=ref, destination=dest)


def verify_graph(refs):
    # The probe emits the load of sdallocx for the first log loop before
    # the call dropping the success payload. Preserve that ordering difference.
    expected = [*ROOT_EDGES[:4], FREE, EXEC, *ROOT_EDGES[6:]]
    check(refs == expected, "retry model graph")


def verify(image, packet, blob):
    check_slots(image)
    check(image.slots[ARC] == hex(SLOTS[ARC][1]), "Arc drop_slow")
    packet.update(target_sha256=unwind.SHA256, lock_sha256=LOCK, source_sha256=digest((HERE/"retry.rs").read_bytes()),
                  target_calls=static(image))
    rows = packet["records"]
    check([r["start"] for r in rows] == list(EDGES), "helper list")
    symbols = {r["start"]: r["symbol"] for r in rows}
    cursor = 0
    for row in rows:
        a = row["start"]
        frame = image.frame(a)
        check(ROLES[a] in row["symbol"] and row["source_offset"] == cursor and
              row["end"] == image.fdes[a]["end"] == a + frame["range"], "identity")
        end = cursor + frame["range"]
        body = blob[cursor:end]
        cursor = end
        check(digest(body) == row["source_body_sha256"], "source hash")
        code = image.body(a, len(body))
        fields = row["relocations"]
        bind(row, code, symbols)
        stats = compare(body, code, fields)
        check(stats["relocation_qualified"], "body drift")
        cause = compare_frame(a, dict(row["compiled_frame"]), frame)
        row.update(fde=frame["fde"], cie=frame["cie_va"], lsda=frame["lsda_va"], frame_result=cause,
                   target_body_sha256=digest(code), **stats)
        check(not compare(body, bytes([code[0]^1])+code[1:], fields)["relocation_qualified"], "opcode")
        for i, field in enumerate(fields):
            check(not compare(body, code, fields[:i]+fields[i+1:])["relocation_qualified"], "omitted field")
            wrong = bytearray(code)
            wrong[field["offset"]] ^= 1
            check(compare(body, wrong, fields)["relocation_qualified"], "mask")
            try:
                bind(row, wrong, symbols)
            except ValueError as error:
                check(str(error) == "redirect", "wrong rejection")
            else:
                raise ValueError("accepted redirect")
        if a in LABELS:
            control = packet["controls"]["system_allocator"][hex(a)]
            check(control["size"] != len(body) and control["sha256"] != digest(body), "system allocator")
    candidate = packet["retry"]
    check(cursor == candidate["source_offset"] and cursor+candidate["size"] == len(blob)
          and digest(blob[cursor:]) == candidate["sha256"], "retry source")
    for a, gap in ((RETRY, candidate), (EXEC, candidate["execution_drop"])):
        n = image.fdes[a]["end"]-a
        check(gap["size"] != n, "revisit unmatched body")
        gap.update(start=a, target_size=n, target_sha256=digest(image.body(a, n)))
    refs = [r["reference"] for r in candidate["fields"]]
    verify_graph(refs)
    wrong = list(refs)
    wrong[8] = LOGS
    try:
        verify_graph(wrong)
    except ValueError as error:
        check(str(error) == "retry model graph", "graph control")
    else:
        raise ValueError("accepted wrong account cleanup")
    off = image._offset(".rodata", TABLE)
    expected = struct.pack("<6Q", 17, 19, 18, 20, 21, 17)
    check(image.data[off:off+48] == expected == bytes.fromhex(candidate["table"]), "OOG mapping")
    check(bytes.fromhex(packet["controls"]["swapped_tags"]) == struct.pack("<6Q", 17, 18, 19, 20, 21, 17),
          "table mutation")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--rebuild", action="store_true")
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--cache", type=Path, default=Path("work/i3922-simulation-transaction"))
    args = parser.parse_args()
    image = unwind.load_target()
    print("RE-011 #3922 node #115", unwind.SHA256)
    if args.rebuild or args.write:
        print(subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
        print(*RUSTC, "--crate-type=rlib --emit=obj -Ccodegen-units=1 -Cllvm-args=-inline-threshold=400")
        print("offline locked journal manifest with simulation features", LOCK)
        cache = args.cache.resolve()
        cache.mkdir(exist_ok=True, parents=True)
        deps = libraries(cache)
        packet, blob = compile_once(cache, deps)
        check((packet, blob) == compile_once(cache, deps), "nonreproducible")
        print("two independent probe builds agree")
        table = compile_once(cache, deps, "table")
        allocator = compile_once(cache, deps, "allocator")
        check(table["drops"] == {hex(r["start"]): dict(size=r["end"]-r["start"],
              sha256=r["source_body_sha256"]) for r in packet["records"][:2]}, "table impacted drops")
        check(allocator["table"] == packet["retry"]["table"], "allocator impacted tags")
        packet["controls"] = dict(system_allocator=allocator["drops"],
                                  swapped_tags=table["table"])
    else:
        packet, blob = json.loads(DOC.read_bytes()), BIN.read_bytes()
    verify(image, packet, blob)
    result = dump(packet)
    if args.write:
        DOC.write_bytes(result)
        BIN.write_bytes(blob)
    check(result == DOC.read_bytes() and blob == BIN.read_bytes(), "packet drift")
    for row in packet["records"]:
        print("witness", hex(row["start"]), row["symbol"])
        print(row["bytes"], "raw", row["raw_equal_bytes"], "outside", row["equal_non_relocation_bytes"],
              "unwind", row["frame_result"], "LSDA sites", len(row["compiled_frame"]["sites"] or []))
        print(row["source_body_sha256"], row["target_body_sha256"])
        for f in row["relocations"]:
            print("+", hex(f["offset"]), f["kind"], hex(f["reference"]), f["symbol"])
    for addr, sites in CALLS.items():
        print(hex(ESTIMATE), "calls", hex(addr), *map(hex, sites))
    print("table", hex(TABLE), struct.unpack("<6Q", bytes.fromhex(packet["retry"]["table"])))
    for gap in (packet["retry"], packet["retry"]["execution_drop"]):
        print("unmatched", hex(gap["start"]), gap["size"], gap["target_size"], gap["sha256"])
    print("controls", packet["controls"])
    print("passed frame, opcode, LSDA, omitted field and masked redirect checks")
    print("verified 22 retry references, six gas tags and six cleanup witnesses")
    print("no new registered windows")


if __name__ == "__main__":
    main()
