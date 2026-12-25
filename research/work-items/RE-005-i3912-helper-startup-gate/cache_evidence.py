"""Compile-only cache teardown. Only object-file relocation fields are compared separately."""
from collections import Counter
from pathlib import Path
import struct

from gate_capture import (DIGEST, DRIVERS, POLLS, VAULTS, compare, direct, expect, need, rip)
from gate_objects import ELFFile, HERE, REPO, encode, name_of, sha, unit

PREFIX = HERE.relative_to(REPO).as_posix()
BODIES = HERE / "cleanup.hex"
RECORDS = HERE / "cleanup.json"
ROLES = {"Vault": VAULTS, "driver": DRIVERS}
TYPES = {"Vault": "core::ptr::drop_in_place::<vault::Vault>",
         "driver": "core::ptr::drop_in_place::<vault::driver::{closure#0}>"}


def extract(path):
    results = {}
    for file in sorted(Path(path).glob("vault.vault.*.rcgu.o")):
        with file.open("rb") as stream:
            elf = ELFFile(stream)
            need(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "cache object")
            for sym in elf.get_section_by_name(".symtab").iter_symbols():
                if (sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]
                        or "drop_in_place" not in sym.name):
                    continue
                name = name_of(sym.name)
                for role, ty in TYPES.items():
                    if name != ty:
                        continue
                    need(role not in results, "duplicate drop glue")
                    row = unit(elf, sym)
                    for field in row["fields"]:
                        raw = field["symbol"] or field["section"].removeprefix(".text.")
                        field["type"] = name_of(raw)
                    results[role] = row
    need(set(results) == set(ROLES), "missing drop glue")
    return results


def bodies(results):
    out, entries = bytearray(), {}
    for role in ROLES:
        obj = results[role]
        entries[role] = dict(offset=len(out), **{k:v for k,v in obj.items() if k != "code"})
        out.extend(bytes.fromhex(obj["code"]))
    return bytes(out), entries


def compiler(path, write):
    import json
    code_path = HERE / "cache.rs"
    stored = HERE / "cache-objects.json"
    if path:
        raw, entries = bodies(extract(path))
        doc = dict(source=sha(code_path.read_bytes()), functions=entries)
        if write:
            BODIES.write_text(raw.hex()+"\n")
            stored.write_bytes(encode(doc))
        need(raw == bytes.fromhex(BODIES.read_text()) and encode(doc) == stored.read_bytes(), "cache rebuild")
        print("compiler ELF", len(raw), sha(raw))
        for control, expected in [("locals",488), ("default",442)]:
            variant = path / control
            if variant.exists():
                check = extract(variant)
                need(check["driver"]["length"] == expected and
                     check["Vault"]["sha256"] == entries["Vault"]["sha256"], "cleanup control")
                print("control", control, "driver", expected, check["driver"]["sha256"], "Vault unchanged")
    data = bytes.fromhex(BODIES.read_text())
    doc = json.loads(stored.read_bytes())
    need(doc["source"] == sha(code_path.read_bytes()), "cache source drift")
    cursor = 0
    result = {}
    for role in ROLES:
        entry = doc["functions"][role]
        code = data[cursor:cursor+entry["length"]]
        need(cursor == entry["offset"] and entry["sha256"] == sha(code)
             and entry["type"] == TYPES[role], "cache source excerpt")
        result[role] = (code, entry)
        cursor += len(code)
    need(cursor == len(data), "extra cache bytes")
    return result


def bind(c, role, k, code, entry):
    start = ROLES[role][k]
    target = c.body(start)
    ops = c.ops(start)
    expected = {
        "<alloc::vec::Vec<vault::VaultSummary> as core::ops::drop::Drop>::drop": 0x23297E0,
        "sdallocx": 0x64DF4A0,
        "release_registry": 0x64E1088,
        "<vault::X as core::ops::drop::Drop>::drop": (0x2A931A0,0x2C820F0)[k],
        "<vault::U<20> as core::ops::drop::Drop>::drop": (0x2AB4880,0x2C9A120)[k],
        "core::ptr::drop_in_place::<core::option::Option<vault::A97i>>": (0x2AC80C0,0x2CAAEF0)[k],
        "core::panicking::panic_in_cleanup": 0x64DF4C0,
        "_Unwind_Resume": 0x63F0A50,
        "slow": 0x64E6F18,
        TYPES["Vault"]: VAULTS[k],
        "<vault::Users as core::ops::drop::Drop>::drop": (0x2AA1FE0,0x2C8DEE0)[k],
    }
    got = {0x64DF4A0:0x635DE30, 0x64E1088:0x15516F0, 0x64DF4C0:0x1680CAB, 0x64E6F18:0x5A8E4C0}
    fields, sites = [], []
    for f in entry["fields"]:
        pos = f["offset"]
        need(f["kind"] in (4, 9) and f["width"] == 4 and f["addend"] == -4
             and code[pos:pos+4] == bytes(4), "unplaced call field")
        dest = start+pos+4+struct.unpack_from("<i", target, pos)[0]
        need(expected[f["type"]] == dest, "drop target")
        pc = start+pos-(2 if f["kind"] == 9 else 1)
        op = ops[pc]
        need(op.mnemonic in ("call", "jmp"), "non-call field")
        if f["kind"] == 9:
            need(rip(op) == dest and c.rel[dest] == got[dest], "drop slot")
        elif dest == 0x63F0A50:
            need(direct(op) == dest and c.plt(dest) == (0x64EE178, "_Unwind_Resume"), "PLT resume")
        else:
            need(direct(op) == dest and dest in c.image.fde_ends, "drop FDE")
        fields.append({key:f[key] for key in ("kind","offset","width","addend")})
        sites.append([pc, op.mnemonic, dest, got.get(dest)])
    need(len(fields) == 16, "drop relocation count")
    comparison = compare(code, target, fields)
    need(comparison["relocation_qualified"], "fixed byte mismatch")
    return dict(start=start, end=start+len(target), source_offset=entry["offset"],
                source_body_sha256=sha(code), target_body_sha256=sha(target), role=role,
                symbol=entry["symbol"], relocations=fields, sites=sites, comparison=comparison)


def neighbors(c, references, k):
    base, vault, driver = POLLS[k], VAULTS[k], DRIVERS[k]
    arc = (0x2A966C0, 0x2C84910)[k]
    parent = (0x2AAB8C0, 0x2C939D0)[k]
    expected = {vault:Counter({base:2, driver:2, arc:2}), driver:Counter({base:2, parent:1})}
    found = [row for row in references if row[-1] in expected]
    for target, counts in expected.items():
        need(Counter(s for s, _, op, t in found if t == target and op == "call") == counts,
             "cache caller census")
    # A first entry and the resume through state +0x1ae2 both materialize this address.
    ops = c.ops(base)
    for pc in ((0x2AED7B4,0x2AEDA19),(0x2CB8DD4,0x2CB9065))[k]:
        expect(ops, pc, "lea rcx, [rbx + 0xcd0]", "mov qword ptr [rsp + 0x40], rcx")
    expect(ops, (0x2AED7FD,0x2CB8E1D)[k], "mov byte ptr [rbx + 0x13d9], 0",
           "mov byte ptr [rbx + 0x13d8], 1", "mov qword ptr [rbx + 0xcd0], rax")
    for pc, reg, flag in [((0x2AEDD4B,0x2CB92D9)[k],"rbx",1), ((0x2AEF712,0x2CBAB3C)[k],"rax",2)]:
        expect(ops, pc, f"mov word ptr [{reg} + 0x13d8], {flag<<8:#x}",
               "mov rdi, qword ptr [rsp + 0x40]", f"call {driver:#x}")
    # The two direct calls above set states 1/2, which skip destruction.
    # The enclosing wrapper can still see a live driver on cancellation.
    for offset, text in [(11, "movzx eax, byte ptr [rdi + 0x709]"),
                         (40, "cmp byte ptr [rbx + 0xdf8], 3"),
                         (144, "cmp byte ptr [rbx + 0x728], 3")]:
        expect(c.ops(driver), driver+offset, text)
    # Passing the same base to the outer cleanup (its selector is +0xe12)
    # makes the suspended inner cleanup reachable in parent state three.
    expect(c.ops(parent), parent+4, "mov rbx, rdi", "movzx eax, byte ptr [rdi + 0xe12]",
           "test eax, eax", f"je {parent+0x49:#x}", "cmp eax, 3", f"jne {parent+0x6d:#x}",
           "mov rdi, rbx", f"call {driver:#x}", "mov byte ptr [rbx + 0xe10], 0")
    outer = [p for p,i in ops.items() if direct(i) == parent]
    need(len(outer) == 2, "outer drop sites")
    for pc in outer:
        expect(ops, pc-5, "mov rdi, qword ptr [rsp + 0x40]", f"call {parent:#x}")
    for s, pc, _, dest in found:
        if s == arc:
            expect(c.ops(arc), pc-7, "lea rdi, [rbx + 0x708]", f"call {vault:#x}")
    anchors = ((0x2AED830, 0x2AED97A, 0x2AEDBCE), (0x2CB8E50, 0x2CB8F9A, 0x2CB91B8))[k]
    labels = [("info_handler_user_role_cache", "822:24", 0x25055D0, 0x1b),
              ("info_handler_small_vault_summaries", "823:36", 0x2504AF0, 0x1e),
              ("info_handler_outcome_meta_cache", "827:27", 0x25034F0, 0x23)]
    constructors = []
    for pc, (name, line, dest, delta) in zip(anchors, labels):
        loc = c.location(rip(ops[pc+7]))
        need(c.data(rip(ops[pc]), len(name)) == name.encode()
             and loc == "info_server/src/abci_state_info_handler.rs:"+line, "cache identifiers")
        expect(ops, pc+0x16, f"mov ecx, {len(name):#x}")
        expect(ops, pc+delta, f"call {dest:#x}")
        constructors.append([pc, name, loc, dest])
    # Confirm frame views and the cache tuple sizes directly at the three copies.
    copy = anchors[-1]+0x28
    expect(ops, copy, "lea rsi, [rbx + 0xcd8]", "lea r14, [rsp + 0x3210]")
    need(c.symbols.get(rip(ops[copy+15])) == "memcpy", "copy slot")
    expect(ops, copy+22, "mov edx, 0x6f8", "mov rdi, r14", "call r13",
           "lea rsi, [rbx + 0x13e0]", "lea rdi, [rsp + 0x3908]", "mov edx, 0x6d0", "call r13",
           "lea rdi, [rsp + 0x3fd8]", f"lea rsi, [rsp + {(0x3E0,0x730)[k]:#x}]",
           "mov edx, 0x6c0", "call r13")
    return dict(sites=found, parent_calls=outer, constructors=constructors, copy_start=copy)


def report(c, functions, references):
    rows = [bind(c, role, k, *functions[role]) for role in ROLES for k in range(2)]
    return dict(target=DIGEST, records=rows, unwind=c.plt(0x63F0A50), callers=[neighbors(c, references, k) for k in range(2)])


def candidates(report):
    labels = {"Vault":"Vault summary cache record drop including vector and optional table cleanup",
              "driver":"Async cache construction drop with two boxed waits and the shared handle"}
    items = []
    for index, rec in enumerate(report["records"]):
        items.append(dict(id=f"node115-i3912-cache-drop-{rec['start']:x}", label=labels[rec["role"]],
                          component="foundation", target="node115", dependency="rust-core",
                          start=rec["start"], end=rec["end"], target_body_sha256=rec["target_body_sha256"],
                          source=dict(path=f"{PREFIX}/cleanup.hex", encoding="hex",
                                      offset=rec["source_offset"], body_sha256=rec["source_body_sha256"]),
                          source_kind="Rust 1.95.0 unplaced compiler ELF drop glue for a typed layout model",
                          boundary_basis="Complete node 115 .text FDE and complete Rust STT_FUNC",
                          evidence=f"{PREFIX}/cleanup.json",
                          relocations=dict(path=f"{PREFIX}/cleanup.json",
                                           pointer=["records",index,"relocations"])))
    return dict(schema_version=1, windows=items)
