#!/usr/bin/env python3
"""Offline #115 deployment check. Never execute the image or extracted code."""
# SPDX-License-Identifier: MIT
import argparse
import collections
import hashlib
import json
import os
from pathlib import Path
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
import unwind_compare_115 as u
from unwind_compare_115 import require
from byte_progress import compare

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
A, END = 0x3C48B40, 0x3C49212
N = END - A
SLOT = 0x64E7D08
CALLERS = [0x2C54DE0, 0x55C7640, 0x55C78A0]
LANDING = [(200, 1041, 1692, 0), (1307, 9, 1712, 0), (1316, 430, 0, 0)]
TARGET = "x86_64-unknown-linux-gnu"
# Declarations for placement. Never read target displacement bytes to fill fields.
DIRECT = {
    "drop_in_place<L1Err>": 0x42320D0,
    "get_owner": 0x3CC6780,
    "any_name": 0x3D2A6B0,
    "digest_pair": 0x38D2CE0,
    "entry": 0x3CD39B0,
    "insert_entry": 0x3F19F10,
    "occupied_value": 0x3F1A750,
    "remove": 0x3CE6720,
    "push": 0x3D16B90,
    "_Unwind_Resume": 0x63F0A50,
}
GOT = {
    "asset_by_name": (0x64E69B8, 0x421A8B0),
    "first_token_name": (0x64E9668, 0x421B150),
    "bcmp": (0x64DF9F8, None),
    "_rjem_sdallocx": (0x64DF4A0, 0x635DE30),
    "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": (0x64DF498, 0x141E264),
    "_rjem_malloc": (0x64DF480, 0x6355830),
    "memcpy": (0x64DF508, None),
}
LITERALS = {
    "token full name must be between 1 and 50 characters long": 0x7BC08E,
    "deployer trading fee share cannot be more than 100%": 0x7BC1D5,
    "cannot use name of existing perp asset": 0x7BC1AF,
    "szDecimals too large": 0x7BC19B,
    "weiDecimals must be at least szDecimals + 5": 0x7BC170,
    "unexpected deployer": 0x7BC0C6,
    "unexpected second token": 0x7BC0EF,
    "unexpected first token": 0x7BC0D9,
    "cannot use canonical name": 0x7BC157,
    "duplicate token names not currently allowed": 0x7BC106,
    "too many tokens": 0x7BC148,
    "token_id already exists": 0x7BC131,
}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def sha(b):
    return hashlib.sha256(b).hexdigest()


def dump(value):
    return (json.dumps(value, indent=2, default=lambda b: b.hex()) + "\n").encode()


def run(cmd, cwd=HERE):
    env = dict(os.environ)
    for key in ("RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS", "RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER"):
        env.pop(key, None)
    env["CARGO_BUILD_JOBS"] = "1"
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=cwd, env=env, check=True)


def find_object(directory):
    found = []
    for file in sorted(directory.glob("deploy_check-*.deploy_check.*.o")):
        obj = u.Object(file.read_bytes())
        for names, sec, off, size in obj.functions():
            if "register" in names:
                require(off == 0 and len(obj.section(sec)) == size, "full STT_FUNC")
                require(obj.section_name(sec) == ".text.register", "symbol section")
                found.append((obj, sec))
    only, = found
    return only


def build(directory, control=False):
    # The scratch package has real path dependencies and its own empty target directory.
    packet = directory / HERE.relative_to(ROOT)
    packet.mkdir(parents=True)
    (directory / "src").symlink_to(ROOT / "src", target_is_directory=True)
    for name in ["Cargo.toml", "Cargo.lock", "alloc.rs", "register.rs", "tests.rs"]:
        shutil.copyfile(HERE / name, packet / name)
    if control:
        path = packet / "register.rs"
        text = path.read_text()
        before = "deployer.tag() != 1 || owner != deployer.as_user().unwrap()"
        after = "!deployer.as_user().is_some_and(|user| owner == user)"
        require(text.count(before) == 1, "control expression")
        path.write_text(text.replace(before, after))
    run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
         "--target", TARGET, "--target-dir", "target", "-j1", "--bin", "deploy_check",
         "--", "--cfg", "comparison", "-Csymbol-mangling-version=v0", "-Csave-temps",
         "-Clinker=true"], packet)
    return find_object(packet / "target" / TARGET / "release" / "deps")


def image_bytes(image, section, address, length):
    start = image._offset(section, address)
    require(image._offset(section, address + length - 1) == start + length - 1, "range")
    return image.data[start:start + length]


def dynamic(image):
    syms = list(image._symtab(".dynsym", ".dynstr"))
    wanted = {SLOT, 0x64EE178} | {v[0] for v in GOT.values()}
    found = {}
    for name in [".rela.dyn", ".rela.plt"]:
        sec = image.secs[name]
        body = image.data[sec["offset"]:sec["offset"] + sec["size"]]
        for addr, info, add in struct.iter_unpack("<QQq", body):
            if addr in wanted or (info == 8 and add == A):
                require(addr not in found, "ambiguous dynamic slot")
                kind, index = info & 0xFFFFFFFF, info >> 32
                require(index < len(syms), "dynamic symbol")
                if kind == 8:
                    require(index == 0, "relative symbol")
                else:
                    require(syms[index][1:] == (2, 0), "undefined function")
                found[addr] = (name, kind, syms[index][0], add)
    expected = {SLOT: (".rela.dyn", 8, "", A),
                0x64EE178: (".rela.plt", 7, "_Unwind_Resume", 0)}
    for name, (addr, helper) in GOT.items():
        expected[addr] = (".rela.dyn", 8, "", helper) if helper else (".rela.dyn", 6, name, 0)
    require(found == expected, "GOT, imports or request slot")
    plt = DIRECT["_Unwind_Resume"]
    stub = image_bytes(image, ".plt", plt, 16)
    require(stub[:2] == b"\xff\x25" and dest(stub, plt, 2) == 0x64EE178, "resume PLT")
    return {"slots": {hex(v): row for v, row in sorted(found.items())}, "resume_plt": stub.hex()}


def dest(data, va, offset):
    return va + offset + 4 + struct.unpack_from("<i", data, offset)[0]


def decode(code, va):
    instructions = list(MD.disasm(code, va))
    require(sum(i.size for i in instructions) == len(code), "incomplete disassembly")
    return instructions


def support(image):
    """Replay the previously registered sources themselves, including their masks."""
    rows = json.loads((HERE / "support.json").read_bytes())
    needed = set(CALLERS) | (set(DIRECT.values()) - {DIRECT["_Unwind_Resume"]})
    needed.update(x for _, x in GOT.values() if x)
    require([r["start"] for r in rows] == sorted(needed), "support inventory")
    replay = []
    for row in rows:
        va, n = row["start"], row["end"] - row["start"]
        require(image.fdes[va]["end"] == va + n, row["id"])
        target = image.body(va, n)
        src = row["source"]
        buf = (ROOT / src["path"]).read_bytes()
        require(src["encoding"] in ("hex", "binary"), "source encoding")
        if src["encoding"] == "hex":
            buf = bytes.fromhex(buf.decode())
        compiled = buf[src["offset"]:src["offset"] + n]
        require(src.get("length", n) == n and sha(compiled) == src["body_sha256"], row["id"])
        require(sha(target) == row["target_body_sha256"], "support target")
        masks = []
        if row["relocations"]:
            info = row["relocations"]
            masks = json.loads((ROOT / info["path"]).read_bytes())
            for key in info["pointer"]:
                masks = masks[key]
        stats = compare(compiled, target, masks)
        require(stats["relocation_qualified"], row["id"])
        replay.append(dict(id=row["id"], start=va, bytes=n, raw=stats["raw_equal_bytes"],
                           fixed=stats["equal_non_relocation_bytes"], relocations=len(masks)))
    return replay


def callers(image):
    sec = image.secs[".text"]
    code = image.data[sec["offset"]:sec["offset"] + sec["size"]]
    # Count this specific RIP-indirect call encoding throughout .text. Validate each hit
    # from the instruction boundary at its enclosing FDE, including the request stores.
    hits = [sec["address"] + m.start() for m in re.finditer(b"\xff\x15", code)
            if m.start() + 6 <= len(code) and dest(code, sec["address"], m.start() + 2) == SLOT]
    require(hits == [va + 0x1C9 for va in CALLERS], "forwarder xrefs")
    out = []
    for va, site in zip(CALLERS, hits):
        body = image.body(va, 602)
        ins = decode(body, va)
        by_addr = {i.address: i for i in ins}
        call = by_addr[site]
        require(call.mnemonic == "call" and call.size == 6 and call.disp_offset == 2, "call width")
        require(call.operands[0].mem.base == x86.X86_REG_RIP and site + 6 + call.disp == SLOT,
                "forwarder target")
        arg = by_addr[va + 0x1BC]
        require(arg.mnemonic == "lea" and arg.operands[0].reg == x86.X86_REG_RDX and
                arg.operands[1].mem.base == x86.X86_REG_RSP and arg.disp == 0x40, "request pointer")
        stores = []
        for i in ins:
            if not va + 0x148 <= i.address < site or not i.operands:
                continue
            op = i.operands[0]
            if (op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RSP and
                    i.mnemonic in ("mov", "movaps", "movups") and 0x40 <= op.mem.disp <= 0xB0):
                stores.append((i.address, op.mem.disp - 0x40, op.size))
        expected = [(0, 16), (16, 16), (32, 8), (40, 8), (48, 8), (56, 8),
                    (64, 8), (72, 8), (80, 8), (88, 4), (92, 1), (93, 16), (109, 4)]
        require(sorted((pos, n) for _, pos, n in stores) == expected, "request stores")
        out.append(dict(start=va, site=site, slot=SLOT, request_stores=stores,
                        invocation=body[0x1BC:0x1CF].hex()))
    return out


def reference_sites(insns):
    starts = {i.address for i in insns}
    sites = {}
    for i in insns:
        if i.group(cs.CS_GRP_JUMP):
            require(i.operands[0].type == x86.X86_OP_IMM and
                    i.operands[0].imm in starts, "jump outside body or into instruction")
        rip = [op for op in i.operands
               if op.type == x86.X86_OP_MEM and op.mem.base == x86.X86_REG_RIP]
        if rip:
            require(len(rip) == 1 and i.disp_size == 4 and i.mnemonic in ("call", "lea"),
                    "unclassified RIP operand")
            off, kind = i.disp_offset, 9 if i.mnemonic == "call" else 2
        elif i.mnemonic == "call":
            require(i.operands[0].type == x86.X86_OP_IMM and i.imm_size == 4, "indirect call")
            off, kind = i.imm_offset, 4
        else:
            continue
        require(off + 4 == i.size, "relocation must terminate instruction")
        sites[i.address - A + off] = (kind, i.address)
    require(collections.Counter(k for k, _ in sites.values()) == {2: 12, 4: 10, 9: 10},
            "reference classes")
    return sites


def local_name(name):
    # Match complete v0 paths while allowing Cargo's crate disambiguator to vary.
    drop = r"_RINvNtCs\w+_4core3ptr13drop_in_placeNtCs\w+_12deploy_check5L1ErrE\w+"
    if re.fullmatch(drop, name):
        return "drop_in_place<L1Err>"
    for helper in DIRECT:
        if re.fullmatch(r"_RNvCs\w+_12deploy_check" + str(len(helper)) + re.escape(helper), name):
            return helper
    raise ValueError(f"unexpected local symbol {name}")


def bindings(obj, sec, image, sites):
    relocs = obj.relocations(sec)
    require(set(relocs) == set(sites), "emitted vs decoded operand locations")
    masks = []
    links = []
    for at, (kind, sym, add) in sorted(relocs.items()):
        require((kind, add) == (sites[at][0], -4), "kind/addend")
        _, _, idx, value, _ = obj.syms[sym]
        symbol = obj.symbol(sym)
        require(value == 0, "unexpected reference interior")
        if kind == 2:
            require(obj.section_name(idx).startswith(".rodata.") and not obj.relocations(idx),
                    "literal section")
            literal = obj.section(idx)
            role = literal.decode("ascii")
            addr = LITERALS[role]
            require(literal == image_bytes(image, ".rodata", addr, len(literal)), role)
        elif kind == 4:
            if idx == 0:
                require(symbol == "_Unwind_Resume", "PLT symbol")
                role = symbol
            else:
                require(obj.section_name(idx) == ".text." + symbol, "local helper")
                role = local_name(symbol)
            addr = DIRECT[role]
        else:
            require(idx == 0 and symbol in GOT, "GOT role")
            role, addr = symbol, GOT[symbol][0]
        masks.append(dict(offset=at, width=4, kind=kind, addend=add))
        links.append(dict(offset=at, instruction=sites[at][1], symbol_or_literal=role,
                          destination=addr))
    expect = collections.Counter(list(DIRECT) + list(GOT) + list(LITERALS) + ["_rjem_sdallocx"] * 3)
    require(collections.Counter(row["symbol_or_literal"] for row in links) == expect, "role inventory")
    return masks, links


def place(raw, masks, links):
    out = bytearray(raw)
    for m, link in zip(masks, links, strict=True):
        at = m["offset"]
        require(link["offset"] == at and raw[at:at + 4] == bytes(4), "nonzero object field")
        # x86-64 RELA: S + A - P. The declared destination is the slot for GOTPCREL.
        struct.pack_into("<i", out, at, link["destination"] + m["addend"] - (A + at))
    return bytes(out)


def check_object(obj, sec, image, control=False):
    target = image.body(A, N)
    code = obj.section(sec)
    require(len(code) == N, "compiled extent")
    source_ins = decode(code, A)
    target_ins = decode(target, A)
    require(len(source_ins) == len(target_ins) == 357, "instruction count")
    sites = reference_sites(source_ins)
    require(sites == reference_sites(target_ins), "target site offsets")
    masks, links = bindings(obj, sec, image, sites)
    stats = compare(code, target, masks)
    for link in links:
        require(dest(target, A, link["offset"]) == link["destination"], "destination")
    placed = place(code, masks, links)
    if control:
        diff = stats["non_relocation_difference_offsets"]
        require(diff == [0x31D, 0x31E, 0x320], f"expected test+je control, got {diff}")
        require(not stats["relocation_qualified"] and placed != target, "control must fail")
        return dict(sha256=sha(code), comparison=stats, owner_test=code[0x31C:0x322].hex())
    require(stats["relocation_qualified"] and stats["equal_non_relocation_bytes"] == 1618,
            "non-relocation mismatch")
    require(placed == target, "declared placement failed")
    source_frame, frame = obj.frame(sec, 0), image.frame(A)
    require(not u.differences(source_frame, frame), "unwind mismatch")
    require(source_frame["sites"] == frame["sites"] == LANDING and not frame["types"],
            "cleanup ranges")
    require(frame["personality"] == "rust_eh_personality" and frame["range"] == N, "FDE")
    result = dict(start=A, end=END, instructions=len(source_ins), source_body_sha256=sha(code),
                  target_body_sha256=sha(target), comparison=stats, relocations=masks,
                  links=links, placed_sha256=sha(placed), target_frame=frame,
                  object_frame=source_frame)
    return code, result


def flip(b, offset):
    return b[:offset] + bytes([b[offset] ^ 1]) + b[offset + 1:]


def negatives(image, code, row):
    target = image.body(A, N)
    masks, links = row["relocations"], row["links"]
    fields = {x for m in masks for x in range(m["offset"], m["offset"] + m["width"])}
    placed = place(code, masks, links)
    for pos in range(N):
        bad = flip(target, pos)
        qualified = compare(code, bad, masks)["relocation_qualified"]
        require(qualified == (pos in fields), "mutation escaped fixed-byte comparison")
        require(bad != placed, "mutation escaped placement comparison")
    for i, link in enumerate(links):
        wrong = list(links)
        wrong[i] = dict(link, destination=link["destination"] + 1)
        require(place(code, masks, wrong) != target, "placement destination mutation")
    require(not compare(code, image.body(A + 1, N), masks)["relocation_qualified"], "shift control")
    frame, source = row["target_frame"], row["object_frame"]
    for field in ["cfa", "cie", "lsda"]:
        bad = dict(frame)
        bad[field] = flip(frame[field], 0)
        require(u.differences(source, bad) == [field], "unwind control")
    return dict(flips=N, rejected_fixed=N - len(fields), rejected_placed=N,
                rejected_wrong_destinations=len(links), shifted_start=True,
                unwind=["cfa", "cie", "lsda"])


def asm(image):
    return "".join(f"{i.address:08x}  {bytes(i.bytes).hex():<30s} {i.mnemonic} {i.op_str}".rstrip() + "\n"
                   for i in decode(image.body(A, N), A)).encode()


def registration(records, code, row):
    base = HERE.relative_to(ROOT).as_posix()
    ev = base + "/records.json"
    src = base + "/body.bin"
    window = dict(id="node115-i3920-deploy-check-3c48b40", component="dex-registry",
                  target="node115", start=A, end=END, label="Spot token deployment checks and registration",
                  source_kind="first-party clean-room rebuild",
                  boundary_basis="Complete #115 FDE, rustc 1.95.0 ThinLTO STT_FUNC, CFI, LSDA, three caller sites and all 32 bindings",
                  target_body_sha256=row["target_body_sha256"], evidence=ev,
                  source=dict(path=src, encoding="binary", offset=0, length=N, body_sha256=sha(code)),
                  relocations=dict(path=ev, pointer=["records", 0, "relocations"]))
    return dict(windows=[window], evidence_sha256={ev: sha(records), src: sha(code)})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="regenerate this packet's captures")
    parser.add_argument("--registration", type=Path, help="write a standalone candidate registry delta")
    args = parser.parse_args()
    print("Linux x86-64 #115, static verification. Python", sys.version.split()[0],
          "Capstone", cs.__version__, flush=True)
    run(["rustc", "+1.95.0", "-vV"])
    run(["cargo", "+1.95.0", "-V"])
    data = (ROOT / u.TARGET).read_bytes()
    require(sha(data) == SHA, "target identity")
    image = u.Image(data, u.TARGET_NAMES)
    print("Node SHA-256", SHA)
    dyn, other, incoming = dynamic(image), support(image), callers(image)
    print("Existing helper and caller windows replayed", len(other))
    print("Request calls", [hex(r["site"]) for r in incoming], "via", hex(SLOT))
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp)
        code, row = check_object(*build(path / "first"), image)
        again, second = check_object(*build(path / "second"), image)
        require(code == again and row == second, "two-build result")
        print("Two independent builds agree on body, all links and exception data", sha(code))
        bad = check_object(*build(path / "control", True), image, control=True)
    controls = negatives(image, code, row)
    print("Control mismatch offsets", bad["comparison"]["non_relocation_difference_offsets"])
    print("Mutation checks", controls)
    print("Full FDE", hex(A), hex(END), "instruction count", row["instructions"])
    stats = row["comparison"]
    print("Raw equal", stats["raw_equal_bytes"], "/", N, "fixed equal",
          stats["equal_non_relocation_bytes"], "/", stats["non_relocation_bytes"])
    print("Placement equal at declared addresses", row["placed_sha256"])
    print("CFI, CIE, personality, LSDA and types equal. Cleanup rows", row["target_frame"]["sites"])
    inputs = {f.name: sha(f.read_bytes()) for f in sorted(HERE.iterdir())
              if f.name in {"Cargo.lock", "Cargo.toml", "support.json", "register.rs", "alloc.rs", "tests.rs"}}
    for rel in ["src/node115-base/src/l1_map.rs", "src/node115-token-id/src/lib.rs",
                "src/node115-token-id/src/registry.rs", "src/node115-token-id/src/keccak.rs",
                "src/node115-sponge-permutation/lib.rs"]:
        inputs[rel] = sha((ROOT / rel).read_bytes())
    records = dump(dict(target_sha256=SHA, inputs=inputs, records=[dict(row, source_offset=0)], dynamic=dyn,
                        requests=incoming, support=other, controls=controls, tag_control=bad))
    for name, contents in [("records.json", records), ("body.bin", code), ("target.asm", asm(image))]:
        if args.write:
            (HERE / name).write_bytes(contents)
        require((HERE / name).read_bytes() == contents, "capture mismatch " + name)
        print(name, sha(contents))
    if args.registration:
        args.registration.write_bytes(dump(registration(records, code, row)))
    print("PASS")


if __name__ == "__main__":
    main()
