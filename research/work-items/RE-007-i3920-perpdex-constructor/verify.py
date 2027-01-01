#!/usr/bin/env python3
"""Static #115 FundingTracker construction and direct helper replay. MIT."""
from pathlib import Path
import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone as cs
from capstone import x86

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
import unwind_compare_115 as unwind
from unwind_compare_115 import require
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TRIPLE = "x86_64-unknown-linux-gnu"
OLD = ROOT / "src/node115-risk-funding-tracker-new"
PREVIOUS = HERE.parent / "RE-007-i3916-funding-tracker-new"
VENDOR = ROOT / "src/node115-risk-spot-hold-reserve/vendor"
# Path kept by #115 panic Locations. Used only as a rustc source-prefix remap.
BUILD_VENDOR = "/home/ubuntu/hl/code_Mainnet/z_vendor"
CTOR = 0x44D9510
EMPTY = 0x64887A0
CTRL = 0x450150
LOC = {(2489, 9): 0x647A820, (169, 43): 0x647A910}
TLS = -0x450
SLOT = 0x64EAAA8
RESUME = 0x63F0A50
END = {CTOR: 0x44D98C9, 0x3F11000: 0x3F11053, 0x44DEC40: 0x44DECF4,
       0x392E0B0: 0x392E13B, 0x44DD6E0: 0x44DD8D8}
CALLS = {0x2D4: 0x3F11000, 0x2E9: 0x3F11000, 0x315: 0x3F11000, 0x341: 0x3F11000,
         0x36D: 0x44DEC40, 0x37F: 0x44DEC40, 0x38E: 0x392E0B0, 0x398: 0x44DEC40,
         0x3A7: 0x44DD6E0}
SITES = [(718, 10, 926, 0), (739, 10, 901, 0), (783, 10, 883, 0), (827, 10, 865, 0),
         (868, 71, 947, 1), (939, 14, 0, 0)]
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return (json.dumps(value, indent=2, default=lambda b: b.hex(), sort_keys=True) + "\n").encode()


def read(image, section, start, length):
    a = image._offset(section, start)
    require(image._offset(section, start + length - 1) == a + length - 1, "section bounds")
    return image.data[a:a + length]


def decode(code, start):
    items = {i.address: i for i in MD.disasm(code, start)}
    require(sum(i.size for i in items.values()) == len(code), "partial disassembly")
    return items


def fde_instructions(image, address, end):
    require(image.fdes[address]["end"] == end, f"FDE {address:#x}")
    return decode(image.body(address, end - address), address)


def rip(i):
    require(i.disp_size == 4 and any(op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP
                                    for op in i.operands), "RIP displacement")
    return i.address + i.size + i.disp


def caller_and_layout(image):
    """Join the caller to the two named writers, checking instructions as well as strings."""
    text = image.secs[".text"]
    va = text["address"]
    code = read(image, ".text", va, text["size"])
    encoded_sites = {}
    for opcode, dest in [(b"\xff\x15", SLOT), (b"\xff\x25", SLOT), (b"\xe8", CTOR), (b"\xe9", CTOR)]:
        hits = [va + m.start() for m in re.finditer(opcode, code) if m.end() + 4 <= len(code)
                and va + m.end() + 4 + struct.unpack_from("<i", code, m.end())[0] == dest]
        require(hits == ([0x446A6E4] if opcode == b"\xff\x15" else []), "constructor xrefs")
        encoded_sites[opcode.hex()] = hits
    caller = fde_instructions(image, 0x4469DE0, 0x446A859)
    require(rip(caller[0x446A6E4]) == SLOT and caller[0x446A6E4].mnemonic == "call", "constructor call")
    require(rip(caller[0x446A723]) == 0x64DF508 and caller[0x446A723].mnemonic == "call", "copy")
    for site, operands in [(0x446A6DC, "rdi, [rsp + 0x140]"), (0x446A70E, "rdi, [rsp + 0x7e0]"),
                           (0x446A716, "rsi, [rsp + 0x140]"), (0x446A7AC, "rdx, [rsp + 0x7c8]")]:
        require(caller[site].mnemonic == "lea" and caller[site].op_str == operands, "frame address")
    require(caller[0x446A71E].op_str == "edx, 0x170" and caller[0x446A7B7].op_str == "0x38b4bf0",
            "copy length and boxing")
    box = fde_instructions(image, 0x38B4BF0, 0x38B4CA8)
    require(box[0x38B4C01].op_str == "rax, rdx" and box[0x38B4C1B].op_str == "rsi, rax"
            and box[0x38B4C16].op_str == "edx, 0x200" and box[0x38B4C29].op_str == "edx, 0x510"
            and rip(box[0x38B4C0F]) == 0x64DF508, "paired row widths")
    dex = fde_instructions(image, 0x4200E90, 0x420104E)
    require(dex[0x4200EA1].op_str == "r15, rsi" and dex[0x4200F7D].op_str == "rsi, [r15 + 0x18]"
            and dex[0x4200FB7].op_str == "rsi, [r15 + 0x188]" and dex[0x4200F87].op_str == "0x44da080"
            and dex[0x4200F66].operands[1].imm == 15
            and read(image, ".rodata", rip(dex[0x4200F5F]), 15) == b"funding_tracker",
            "PerpDex field and next-field boundary")
    writer = fde_instructions(image, 0x44DA080, 0x44DA45D)
    require(writer[0x44DA090].op_str == "r14, rsi" and writer[0x44DA0AE].op_str == "edx, 9",
            "nine-field writer base")
    # Key reference, key length, field access, expected displacement, read operand.
    fields = [
        ("asset_to_premiums", 0x44DA100, 0x44DA107, 0x44DA11A, 0x120, "rax, qword ptr [r14 + 0x120]"),
        ("override_impact_usd", 0x44DA222, 0x44DA229, 0x44DA248, 0, "rdx, r14"),
        ("default_clamp", 0x44DA26B, 0x44DA272, 0x44DA25B, 0x140, "xmm0, qword ptr [r14 + 0x140]"),
        ("default_impact_usd", 0x44DA2B4, 0x44DA2BB, 0x44DA2D2, 0x148, "rdx, qword ptr [r14 + 0x148]"),
        ("hl_only_perps", 0x44DA2FC, 0x44DA303, 0x44DA31A, 0x150, "rdx, [r14 + 0x150]"),
        ("use_binance_formula", 0x44DA340, 0x44DA34C, 0x44DA339, 0x168, "r8d, dword ptr [r14 + 0x168]"),
        ("perp_to_funding_multiplier", 0x44DA368, 0x44DA374, 0x44DA364, 0x48, "r8, [r14 + 0x48]"),
        ("perp_to_funding_interest_rate", 0x44DA393, 0x44DA39F, 0x44DA38C, 0x90, "r8, [r14 + 0x90]"),
        ("perp_to_funding_clamp", 0x44DA3BE, 0x44DA3CA, 0x44DA3B7, 0xD8, "r14, 0xd8"),
    ]
    records = []
    for key, ref, size, access, offset, op in fields:
        string = rip(writer[ref])
        require(writer[ref].mnemonic == "lea" and writer[size].operands[1].imm == len(key)
                and read(image, ".rodata", string, len(key)) == key.encode(), "serialized field name")
        require(writer[access].op_str == op, "serialized field operand")
        displacement = writer[access].operands[1].imm if access == 0x44DA3B7 else writer[access].disp
        require(displacement == offset, "serialized field offset")
        records.append(dict(name=key, literal=string, reference=ref, length_site=size,
                            access=access, operand=op, offset=offset))
    flag = fde_instructions(image, 0x44FB6F0, 0x44FB80D)
    require(writer[0x44DA354].op_str == "0x44fb6f0" and flag[0x44FB6FE].op_str == "ebp, r8d"
            and flag[0x44FB73A].op_str == "bpl, 0xc2" and writer[0x44DA3D2].op_str == "r8, r14",
            "low-byte bool and final map address")
    return dict(xrefs=encoded_sites, slot=SLOT, caller=0x4469DE0, copy=0x446A723, box=0x38B4BF0,
                field_offset=0x18, length=0x170, writer=0x4200E90, inner_writer=0x44DA080, fields=records)


def dynamic_links(image):
    expected = {
        SLOT: (8, "", CTOR), EMPTY: (8, "", CTRL),
        0x64DF508: (6, "memcpy", 0), 0x64EE178: (7, "_Unwind_Resume", 0),
        0x64DF4C0: (8, "", 0x1680CAB), 0x64DF4A0: (8, "", 0x635DE30),
        0x64DF520: (8, "", 0x1681DA0),
        **{at: (8, "", 0x43B901) for at in LOC.values()},
    }
    symbols = list(image._symtab(".dynsym", ".dynstr"))
    found = {}
    for section in [".rela.dyn", ".rela.plt"]:
        s = image.secs[section]
        for addr, info, add in struct.iter_unpack("<QQq", read(image, section, s["address"], s["size"])):
            if addr in expected or (info == 8 and add == CTOR) or EMPTY <= addr < EMPTY + 32:
                require(addr not in found, "ambiguous dynamic relocation")
                found[addr] = (info & 0xFFFF_FFFF, symbols[info >> 32][0], add)
    require(found == expected, "dynamic references")
    stub = decode(read(image, ".plt", RESUME, 16), RESUME)[RESUME]
    require(stub.mnemonic == "jmp" and rip(stub) == 0x64EE178, "unwind jump slot")
    # This separate Book constructor has a RandomState GOTTPOFF witness.
    tls_book = fde_instructions(image, 0x38CCA40, 0x38CCC1D)
    require(tls_book[0x38CCAB7].op_str.startswith("r12, ") and
            tls_book[0x38CCAB7].operands[1].imm == TLS and tls_book[0x38CCBF0].op_str == "0x3f11000",
            "outside TLS witness")
    base = struct.unpack_from("<Q", image.data, 32)[0]
    width, count = struct.unpack_from("<HH", image.data, 54)
    heads = [struct.unpack_from("<IIQQQQQQ", image.data, base + i * width) for i in range(count)]
    tls, = [h for h in heads if h[0] == 7]
    require(tls[6:] == (0x1180, 16) and -tls[6] <= TLS and TLS + 17 <= 0, "PT_TLS bounds")
    return dict(dynamic=found, tls_header=tls, tls_witness=0x38CCAB7)


def replay_dependencies(image):
    needed = {0x1680CAB, 0x1681DA0, 0x3905A40, 0x390D330, 0x4200E90, 0x5C9FDB0, 0x5CAD7B0, 0x635DE30}
    results = []
    for row in json.loads((HERE / "support.json").read_bytes()):
        va, src = row["start"], row["source"]
        n, off = src["length"], src["offset"]
        require(row["target"] == "node115" and src["encoding"] == "binary" and va in needed,
                "support inventory")
        needed.remove(va)
        require(image.fdes[va]["end"] == row["end"] == va + n, "support extent")
        compiled = (ROOT / src["path"]).read_bytes()[off:off + n]
        target = image.body(va, n)
        require(sha(compiled) == src["body_sha256"] and sha(target) == row["target_body_sha256"],
                "support hashes")
        rel, ref = [], row["relocations"]
        if ref:
            rel = json.loads((ROOT / ref["path"]).read_bytes())
            for key in ref["pointer"]:
                rel = rel[key]
        cmp = compare(compiled, target, rel)
        require(cmp["relocation_qualified"], "support mismatch")
        results.append(dict(id=row["id"], address=va, length=n, raw=cmp["raw_equal_bytes"],
                            outside=cmp["non_relocation_bytes"], fields=len(rel)))
    require(not needed, "missing dependency")
    return results


def run(cmd, cwd, env):
    print("+", *cmd, flush=True)
    # Keep paths out of the permanent log. On failure surface Cargo diagnostics.
    output = subprocess.run(cmd, cwd=cwd, env=env, text=True, capture_output=True)
    if output.returncode:
        raise RuntimeError(output.stderr + output.stdout)
    if output.stdout:
        print(output.stdout.strip())
    return output.stdout


def build(tmp, mode, tests=False):
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("RUSTFLAGS", "CARGO_PROFILE_", "CARGO_ENCODED_RUSTFLAGS",
                                "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_BUILD_RUSTFLAGS"))}
    out = tmp / "target"
    for key in ("JEMALLOC_OVERRIDE", "JEMALLOC_SYS_WITH_MALLOC_CONF"):
        env.pop(key, None)
    env.update(CARGO_BUILD_JOBS="1", CARGO_INCREMENTAL="0", CARGO_TARGET_DIR=str(out))
    args = ["--release", "--offline", "--locked", "-j1"]
    if mode == "previous":
        name = "risk_funding_tracker_new"
        env["RUSTFLAGS"] = "-Csymbol-mangling-version=v0 -Csave-temps"
        run(["cargo", "+1.95.0", "build", *args], OLD, env)
        deps = out / "release/deps"
    else:
        name = "funding_tracker"
        folder = tmp / HERE.relative_to(ROOT)
        if mode != "changed":
            folder.mkdir(parents=True)
            (tmp / "src").symlink_to(ROOT / "src", target_is_directory=True)
        for file in ["funding.rs", "Cargo.toml", "Cargo.lock"]:
            shutil.copyfile(HERE / file, folder / file)
        if mode == "changed":
            f = folder / "funding.rs"
            text = f.read_text()
            for old, new in [("default_clamp: 0.0003,", "default_clamp: 0.0004,"),
                             ("Ntl(6_000_000_000)", "Ntl(6_000_000_001)"),
                             ("use_binance_formula: false,", "use_binance_formula: true,")]:
                require(text.count(old) == 1, "control substitution")
                text = text.replace(old, new)
            f.write_text(text)
        paths = [VENDOR, VENDOR.resolve(), tmp / VENDOR.relative_to(ROOT)]
        env["CARGO_ENCODED_RUSTFLAGS"] = "\x1f".join(
            f"--remap-path-prefix={path}={BUILD_VENDOR}" for path in dict.fromkeys(paths))
        args += ["--target", TRIPLE]
        run(["cargo", "+1.95.0", "rustc", *args, "--", "-Csave-temps"], folder, env)
        if tests:
            report = run(["cargo", "+1.95.0", "test", *args, "--", "--exact", "--test-threads=1",
                          "tests::empty_headers_and_defaults",
                          "tests::independent_tables_and_instances_at_key_boundaries"], folder, env)
            require("2 passed; 0 failed" in report, "Rust controls")
        deps = out / TRIPLE / "release/deps"
    return [unwind.Object(o.read_bytes()) for o in sorted(deps.glob(f"{name}-*.{name}.*.rcgu.o"))]


def symbol(objects, pred):
    records = [(obj, sec, size) for obj in objects for names, sec, offset, size in obj.functions()
               if offset == 0 and any(pred(name) for name in names)]
    require(len(records) == 1, f"STT_FUNC hits {len(records)}")
    obj, sec, size = records[0]
    require(len(obj.section(sec)) == size, "complete function section")
    return obj, sec


def direct_functions(objects, previous=False):
    fn = symbol(objects, (lambda s: s.endswith("14FundingTracker3new")) if previous
                else (lambda s: s == "funding_tracker"))
    obj, sec = fn
    calls = {off: obj.symbol(idx) for off, (kind, idx, add) in obj.relocations(sec).items()
             if kind == 4 and obj.symbol(idx) != "_Unwind_Resume"}
    require(calls.keys() == CALLS.keys(), "constructor's direct call inventory")
    marker = {0x3F11000: "16get_or_init_slow", 0x44DEC40: "SeqMap" if previous else "IndexMap",
              0x392E0B0: "BTreeMap", 0x44DD6E0: "L1Map"}
    funcs = {CTOR: fn}
    for off, addr in CALLS.items():
        require(marker[addr] in calls[off], "wrong helper type")
        resolved = symbol(objects, lambda name: name == calls[off])
        require(funcs.setdefault(addr, resolved) == resolved, "divergent cleanup aliases")
    require(funcs.keys() == END.keys(), "internal functions")
    return funcs


def previous(image, objects):
    results = []
    before = (PREVIOUS / "body.bin").read_bytes()
    entry, = json.loads((PREVIOUS / "records.json").read_bytes())["functions"]
    for va, (obj, sec) in direct_functions(objects, True).items():
        code, n = obj.section(sec), END[va] - va
        if va == CTOR:
            require(code == before and sha(before) == entry["source_sha256"], "baseline constructor")
        result = dict(address=va, length=len(code), expected=n, source_sha256=sha(code),
                      unwind=unwind.cause(obj.frame(sec, 0), image.frame(va)))
        if len(code) == n:
            fields = [dict(offset=off, kind=k, addend=add,
                           **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
                      for off, (k, _, add) in obj.relocations(sec).items()]
            result["comparison"] = compare(code, image.body(va, n), fields)
        else:
            result["comparison_mode"] = "extent-mismatch"
        results.append(result)
    print("Previous probe", [(hex(r["address"]), r["length"], r["expected"], r["unwind"])
                             for r in results])
    return results


def literal_pointer(obj, sec):
    (off, (kind, idx, add)), = obj.relocations(sec).items()
    _, _, dest, val, _ = obj.syms[idx]
    require((off, kind, add, val) == (0, 1, 0, 0) and dest != 0, "literal pointer")
    return obj.section(dest)


def location(image, objects, name):
    (obj, sec), = [(o, idx) for o in objects for n, ty, idx, start, size in o.syms
                   if idx and o.text(n) == name and start == 0 and size == 24]
    raw = obj.section(sec)
    _, size, line, col = struct.unpack("<QQII", raw)
    addr = LOC[line, col]
    file = literal_pointer(obj, sec)
    require(raw == read(image, ".data.rel.ro", addr, 24), "hashbrown panic Location")
    require(file[:size] == read(image, ".rodata", 0x43B901, size) ==
            (BUILD_VENDOR + "/hashbrown-0.15.2/src/raw/mod.rs").encode(), "hashbrown file")
    return addr, f"hashbrown 0.15.2 raw/mod.rs {line}:{col}"


def empty_table(image, obj, idx):
    _, _, sec, start, _ = obj.syms[idx]
    require(start == 0 and obj.section_name(sec).startswith(".data.rel.ro."), "empty map section")
    require(obj.section(sec) == bytes(32) == read(image, ".data.rel.ro", EMPTY, 32), "empty table")
    require(literal_pointer(obj, sec) == bytes([255]) * 16 == read(image, ".rodata", CTRL, 16),
            "empty control group")


def bind(image, objects, va, obj, at, kind, idx, add):
    """Resolve by symbol, source Location, or the declared role. No target disp32 inputs."""
    name = obj.symbol(idx)
    if kind == 2 and va == CTOR:
        empty_table(image, obj, idx)
        require(add in (-4, 12), "empty header half")
        return EMPTY, "hashbrown empty table"
    require(add == -4, "unexpected addend")
    if kind == 2 and va == 0x44DEC40:
        return location(image, objects, name)
    if kind == 22 and va == CTOR and at == 45 and "11RandomState3new4KEYS" in name:
        return TLS, "std RandomState KEYS"
    if kind == 4:
        if va == CTOR and at in CALLS:
            # The STT_FUNC targets were resolved by exact object symbol names in direct_functions.
            role = {0x3F11000: "Storage::get_or_init_slow", 0x44DEC40: "IndexMap drop",
                    0x392E0B0: "selected-set BTreeMap drop", 0x44DD6E0: "premiums L1Map drop"}
            return CALLS[at], role[CALLS[at]]
        if name == "_Unwind_Resume":
            return RESUME, name
        if va == 0x3F11000 and "6random5linux9getrandom" in name:
            return 0x5C9FDB0, "Linux getrandom"
        if va in (0x392E0B0, 0x44DD6E0) and "10dying_next" in name:
            return (0x390D330 if va == 0x392E0B0 else 0x3905A40), "BTreeMap dying_next"
    if kind == 9:
        if name == "_rjem_sdallocx":
            return 0x64DF4A0, name
        if name.endswith("16panic_in_cleanup"):
            return 0x64DF4C0, "panic_in_cleanup"
        if name.endswith("24panic_const_add_overflow"):
            return 0x64DF520, "panic_const_add_overflow"
    raise ValueError(f"unclassified relocation {at:#x} {kind} {name}")


def references(ins, base):
    """Enumerate RIP and call/jump fields from instruction boundaries, independent of RELAs."""
    fields = {}
    for i in ins.values():
        if any(o.type == x86.X86_OP_MEM and o.mem.base == x86.X86_REG_RIP for o in i.operands):
            require(i.disp_size == 4 and i.disp_offset + 4 == i.size, "RIP operand")
            kind = 9 if i.mnemonic in ("call", "jmp", "mov") else 2
            if i.mnemonic == "mov" and i.operands[0].reg == x86.X86_REG_R15 and base == CTOR:
                kind = 22
            fields[i.address - base + i.disp_offset] = kind
        elif i.address in (0x44DD7CB, 0x44DD87A) and base == 0x44DD6E0:
            site = 0x44DD7A0 if i.address == 0x44DD7CB else 0x44DD830
            reg = x86.X86_REG_R13 if i.address == 0x44DD7CB else x86.X86_REG_R15
            require(i.mnemonic == "call" and i.operands[0].type == x86.X86_OP_REG and
                    i.operands[0].reg == reg == ins[site].operands[0].reg and
                    fields[site - base + ins[site].disp_offset] == 9 and
                    all(reg not in j.regs_access()[1] for j in ins.values()
                        if site < j.address < i.address), "deallocation call register")
        elif i.mnemonic == "call":
            require(i.operands[0].type == x86.X86_OP_IMM and i.imm_size == 4, "indirect call")
            fields[i.address - base + i.imm_offset] = 4
        elif i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == x86.X86_OP_IMM and i.operands[0].imm in ins, "jump boundary")
    return fields


def place(code, va, relas):
    output = bytearray(code)
    for r in relas:
        at = r["offset"]
        require(code[at:at + 4] == bytes(4), "nonzero source field")
        if r["kind"] == 22:
            # Initial-exec MOV r64, [rip+disp32] -> local-exec MOV r64, imm32.
            rex, mov, modrm = code[at - 3:at]
            require(rex == 0x4C and mov == 0x8B and modrm == 0x3D, "TLS source register")
            output[at - 3:at] = bytes((0x49, 0xC7, 0xC0 | ((modrm >> 3) & 7)))
            value = r["binding"]
        else:
            value = r["binding"] + r["addend"] - (va + at)
        struct.pack_into("<i", output, at, value)
    return bytes(output)


def compare_one(image, objects, va, obj, sec):
    code, n = obj.section(sec), END[va] - va
    require(len(code) == n and image.fdes[va]["end"] == END[va], "complete extent")
    target = image.body(va, n)
    fields = references(decode(code, va), va)
    relas = []
    for at, (kind, idx, add) in sorted(obj.relocations(sec).items()):
        require(fields.pop(at) == kind, "instruction/relocation class")
        addr, role = bind(image, objects, va, obj, at, kind, idx, add)
        row = dict(offset=at, width=4, kind=kind, addend=add, binding=addr, symbol_role=role)
        if kind == 22:
            row["relaxation"] = "gottpoff-ie-le"
        relas.append(row)
    require(not fields, "instruction references remaining")
    stats = compare(code, target, relas)
    require(stats["relocation_qualified"] and place(code, va, relas) == target, "placed bytes")
    source_frame, target_frame = obj.frame(sec, 0), image.frame(va)
    require(not unwind.differences(source_frame, target_frame), "unwind bytes")
    require(source_frame["sites"] == target_frame["sites"], "cleanup ranges")
    if va == CTOR:
        require(code == (PREVIOUS / "body.bin").read_bytes(), "compatible constructor")
        require(len(relas) == 20 and target_frame["sites"] == SITES and
                target_frame["personality"] == "rust_eh_personality", "construction unwinding")
    return dict(start=va, end=END[va], source_sha256=sha(code), target_sha256=sha(target),
                comparison=stats, relocations=relas, placed_sha256=sha(place(code, va, relas)),
                source_frame=source_frame, target_frame=target_frame)


def iterator_variants(image, objects, funcs):
    """Deeper B-tree callees are checked separately from the direct-helper claim."""
    comparison = []
    for va, at, dest in [(0x44DD6E0, 0x138, 0x3905A40), (0x392E0B0, 0x77, 0x390D330)]:
        parent, sec = funcs[va]
        symbol_name = parent.symbol(parent.relocations(sec)[at][1])
        obj, child = symbol(objects, lambda s: s == symbol_name)
        src, n = obj.section(child), image.fdes[dest]["end"] - dest
        row = dict(caller=va, target=dest, length=len(src), target_length=n, source_sha256=sha(src))
        if len(src) == n:
            fields = [dict(offset=off, kind=k, width=4, addend=add)
                      for off, (k, _, add) in obj.relocations(child).items()]
            row["comparison"] = compare(src, image.body(dest, n), fields)
        else:
            row["comparison_mode"] = "extent-mismatch"
        comparison.append(row)
    return comparison


def measured(image, objects):
    funcs = direct_functions(objects)
    rows, archive = [], bytearray()
    for va, (obj, sec) in funcs.items():
        row = compare_one(image, objects, va, obj, sec)
        if va != CTOR:
            row["helper_offset"] = len(archive)
            archive += obj.section(sec)
        rows.append(row)
    return rows, bytes(archive), iterator_variants(image, objects, funcs)


def flip(data, index):
    return data[:index] + bytes((data[index] ^ 1,)) + data[index + 1:]


def controls(image, rows, raw, changed):
    total, shifted, frame_count = 0, 0, 0
    for row in rows:
        va, n = row["start"], row["end"] - row["start"]
        if va == CTOR:
            code = (PREVIOUS / "body.bin").read_bytes()
        else:
            at = row["helper_offset"]
            code = raw[at:at + n]
        target, relas = image.body(va, n), row["relocations"]
        result = place(code, va, relas)
        for pos in range(n):
            try:
                wrong = place(flip(code, pos), va, relas)
            except ValueError:
                wrong = None
            require(wrong != target and result != flip(target, pos), "single-byte bit change")
            total += 2
        for idx, record in enumerate(relas):
            wrong = relas.copy()
            wrong[idx] = dict(record, binding=record["binding"] + 1)
            require(place(code, va, wrong) != target, "changed destination")
            shifted += 1
        src, wanted = row["source_frame"], row["target_frame"]
        for key in ["cie", "cfa", "lsda"]:
            for i in range(len(src[key] or b"")):
                bad = dict(src, **{key: flip(src[key], i)})
                require(unwind.differences(bad, wanted) == [key], "changed unwind data")
                frame_count += 1
    obj, sec = symbol(changed, lambda s: s == "funding_tracker")
    code = obj.section(sec)
    relas = [dict(offset=off, kind=k, width=4, addend=add,
                  **({"relaxation": "gottpoff-ie-le"} if k == 22 else {}))
             for off, (k, _, add) in obj.relocations(sec).items()]
    stats = compare(code, image.body(CTOR, END[CTOR] - CTOR), relas)
    differences = set(stats["non_relocation_difference_offsets"])
    require(differences and all(any(a <= CTOR + i < b for i in differences)
                                for a, b in [(0x44D96C5, 0x44D96CF), (0x44D96D6, 0x44D96E0),
                                             (0x44D96FF, 0x44D9706)]), "source changes escaped")
    return dict(single_bit_rejections=total, shifted_destinations=shifted, unwind_flips=frame_count,
                changed_defaults=dict(body_hex=code.hex(), relocations=relas, comparison=stats))


def assembly(image):
    output = []
    for va, end in END.items():
        output.append(f"\n# {va:#x}..{end:#x}")
        for i in fde_instructions(image, va, end).values():
            output.append(f"{i.address:#x}  {i.bytes.hex():<32} {i.mnemonic:<8} {i.op_str}".rstrip())
    return ("\n".join(output).lstrip() + "\n").encode()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true", help="replace this packet's captures")
    args = parser.parse_args()
    require(platform.system() == "Linux" and platform.machine() == "x86_64", TRIPLE)
    print(HERE.name, "Linux x86-64 node #115", SHA, flush=True)
    print("Python", platform.python_version(), "Capstone", cs.__version__)
    run(["rustc", "+1.95.0", "-vV"], HERE, os.environ)
    require(unwind.SHA256 == SHA, "target identity")
    image = unwind.load_target()
    layout = caller_and_layout(image)
    links = dynamic_links(image)
    support = replay_dependencies(image)
    print("Validated caller, paired box, nine named writer offsets and", len(support), "prior bodies.")
    with tempfile.TemporaryDirectory() as path:
        tmp = Path(path)
        baseline = previous(image, build(tmp / "prior", "previous"))
        rows, raw, nested = measured(image, build(tmp / "one", "exact", tests=True))
        repeat = measured(image, build(tmp / "two", "exact"))
        require((rows, raw, nested) == repeat, "two fresh builds disagree")
        bad = controls(image, rows, raw, build(tmp / "two", "changed"))
    for r in rows:
        cmp = r["comparison"]
        print(hex(r["start"]), cmp["bytes"], "raw", cmp["raw_equal_bytes"], "outside",
              cmp["equal_non_relocation_bytes"], "fields", len(r["relocations"]), "placed and unwind equal")
    print("Same-build deeper B-tree iterators", [(hex(r["target"]), r["length"], r["target_length"],
          r.get("comparison", {}).get("equal_non_relocation_bytes")) for r in nested])
    print("Rejected source/target bit changes", bad["single_bit_rejections"], "shifted destinations",
          bad["shifted_destinations"], "unwind flips", bad["unwind_flips"])
    print("Changed defaults non-relocation offsets",
          bad["changed_defaults"]["comparison"]["non_relocation_difference_offsets"])
    packet = dict(target_sha256=SHA, prior=baseline, records=rows, nested_iterators=nested, links=links,
                  layout=layout, prior_windows=support, negative=bad)
    for name, data in [("records.json", encode(packet)), ("helpers.bin", raw), ("target.asm", assembly(image))]:
        if args.record:
            (HERE / name).write_bytes(data)
        require((HERE / name).read_bytes() == data, "capture mismatch " + name)
        print(sha(data), name)
    print("PASS two clean builds and all controls. No component or window count changes.")


if __name__ == "__main__":
    main()
