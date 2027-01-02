"""Verify complete tracing-core metadata methods and their dispatch context on node #115."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys

import capstone
from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
SUB = "RE-002-node115-tracing-subscriber-link"
REG = "RE-002-node115-tracing-dispatch-link"
ALT = "RE-001-node115-alt-serde-json-seq-tuples-w2"
SV1 = "RE-001-node115-wave20-unattributed-a-census/harness/thinlto_sv1"
PINS = {
    SUB+"/probe/Cargo.toml": "e4a4c7010fe928c67b729273b0fa5f641251536f7f47b8e2b66b0d9038ad0758",
    SUB+"/probe/Cargo.lock": "1b9fbcc1863aa56e8587e16ba5a1baf8f01196cc6a06947b1c58a6ece68621d3",
    SUB+"/probe/src/main.rs": "9cc502442f87a13be714061827073d5891e452f5ab619dc784c6799122abf2fa",
    SUB+"/linked-comparison.json": "b7e5218d1179f4869529023372c5e04713f272a3267292b6e64969caf3dd70a5",
    REG+"/linked-comparison.json": "0b5b2d76a515907555965888a83d899667dfde99a19167679af5d3cefc702af9",
    ALT+"/census.json": "644896f209eabdced264d45b6b71d49f5a4451b5656b6f6f4e04e5304b009712",
    ALT+"/bodies.bin": "5a23720a96685c6f5d9647094cf040c2b1f5003f36d5094c1b0a8c4e1ed163a1",
    SV1+"/Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    SV1+"/Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    SV1+"/src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
}
PROBE = "3461e3512c182deb0c12951b0eb6dc5235162ec9c8e51b9b2a4975eff16044f9"
CONTROL = {
    "thinlto_sv1-eefa8ce319e0a58e.h2-effc967c5e36201d.h2.256dbcbb50f533ab-cgu.00.rcgu.o.rcgu.o":
        "3673dd8835675c2e77fe0cdd76883f63ce087983be9d694370c0c71b68b804fd",
    "thinlto_sv1-eefa8ce319e0a58e.tracing_core-53fb8f3172e857b8.tracing_core.878bac5fb4ea85f-cgu.1.rcgu.o.rcgu.o":
        "65c07b2d322c79f92127a31eb3b2ad4c95895b1bf4636e6ad56728f2ef5e73ae",
}
INTEREST = 0x5d002e0
REGISTER = 0x5d000d0
METHODS = {24: "12set_interest", 32: "8metadata", 40: "15private_type_id"}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def extract(files):
    source, tables = {}, []
    for path in sorted(files):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
        syms = obj.get_section_by_name(".symtab")
        relocs = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        for idx in relocs:
            table = obj.get_section(idx)
            if not table.name.startswith(".data.rel.ro.") or table["sh_size"] != 48:
                continue
            entries = list(relocs[idx].iter_relocations())
            names = {}
            for r in entries:
                ref = syms.get_symbol(r["r_info_sym"])
                refname = ref.name or obj.get_section(ref["st_shndx"]).name.removeprefix(".text.")
                names[r["r_offset"]] = refname
            if not all(label in names.get(k, "") for k, label in METHODS.items()):
                continue
            require(len(entries) == 3 and all(r["r_info_type"] == 1 and not r["r_addend"] for r in entries)
                    and struct.unpack("<6Q", table.data()) == (0, 24, 8, 0, 0, 0), "compiler descriptor")
            tables.append(dict(member=path.name, section=table.name, names=names))
        for s in syms.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            name = s.name
            if "tracing_core" not in name or "Callsite" not in name:
                continue
            keys = [k for k, text in METHODS.items() if text in name]
            if not keys:
                continue
            k, = keys
            require(k == 40 or "DefaultCallsite" in name, "callsite impl")
            idx = s["st_shndx"]
            sec = obj.get_section(idx)
            code = sec.data()
            require(not s["st_value"] and sec["sh_flags"] & 4 and len(code) == s["st_size"],
                    "whole function")
            item = dict(member=path.name, symbol=name, sha256=digest(code), body=code.hex(), fields=[])
            if k != 40:
                require(idx not in relocs, "unexpected field")
            else:
                r, = list(relocs[idx].iter_relocations())
                ref = syms.get_symbol(r["r_info_sym"])
                require((r["r_offset"], r["r_info_type"], r["r_addend"]) == (6, 2, -4), "TypeId field")
                typ = obj.get_section(ref["st_shndx"]).data()[ref["st_value"]:ref["st_value"]+16]
                require(len(typ) == 16, "literal size")
                item.update(literal=typ.hex(), fields=[dict(offset=6, width=4, kind=2, addend=-4)])
            require(k not in source, "duplicate source")
            source[k] = item
    table, = tables
    require(table["names"] == {k: src["symbol"] for k, src in source.items()}, "symbol dispatch")
    return dict(methods=source, table=table)


def build(args):
    root = args.build.resolve()
    root.mkdir(parents=True, exist_ok=False)
    require(digest((PACKET / "rows.rs").read_bytes()) == PROBE, "probe")
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in
            subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True), "compiler")
    target = "x86_64-unknown-linux-gnu"
    manifest = args.prior / SUB / "probe/Cargo.toml"
    subprocess.run(["cargo", "+1.95.0", "build", "-p", "tracing-core", "--target", target,
                    "--offline", "--locked", "--release", "--manifest-path", str(manifest.resolve())],
                   check=True, env=dict(os.environ, CARGO_TARGET_DIR=str(root), RUSTFLAGS="-C save-temps"))
    deps = root / target / "release/deps"
    lib, = list(sorted(deps.glob("libtracing_core-*.rlib")))
    output = root / "probe"
    output.mkdir()
    subprocess.run(["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
                    "-Ccodegen-units=16", "-L", "dependency="+str(deps), "--out-dir", str(output),
                    "--crate-name", "node115_callsite", "-Clto=thin", "-Csave-temps",
                    "--extern", "tracing_core="+str(lib), "rows.rs"], cwd=PACKET, check=True)
    capture = extract(list(sorted(output.glob("node115_callsite.node115_callsite.*.rcgu.o"))) +
                      list(sorted(output.glob("node115_callsite.tracing_core-*.rcgu.o"))))
    control = args.target / target / "release/deps"
    require(all(digest((control / p).read_bytes()) == pin for p, pin in CONTROL.items()), "control objects")
    other = extract([control / p for p in CONTROL])
    require(all(capture["methods"][k]["body"] == other["methods"][k]["body"] for k in METHODS),
            "version control code")
    return capture, other


def registrations(text, frames, slots, tables):
    bases = sorted(frames)
    data = text.data()
    base = text["sh_addr"]
    pending = defaultdict(list)
    for m in re.finditer(rb"\x48[\x8b\x8d]\x3d....\xff\x15", data, re.DOTALL):
        i = m.start()
        va = base+i
        target = va+13+struct.unpack_from("<i", data, i+9)[0]
        if slots.get(target) != REGISTER:
            continue
        operand = va+7+struct.unpack_from("<i", data, i+3)[0]
        direct = data[i+1] == 0x8d
        receiver = operand if direct else slots.get(operand)
        if receiver not in tables:
            continue
        caller = bases[bisect_right(bases, va)-1]
        if va+13 <= frames[caller]["end"]:
            pending[caller].append((va, receiver, operand, target))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    result = defaultdict(list)
    for caller, items in sorted(pending.items()):
        raw = data[caller-base:frames[caller]["end"]-base]
        instructions = {q: (n, op) for q, n, op, _ in md.disasm_lite(raw, caller)}
        for addr, receiver, operand, target in items:
            if instructions.get(addr) not in ((7, "lea"), (7, "mov")):
                continue
            require(instructions.get(addr+7) == (6, "call"), "decoded register call")
            result[tables[receiver]].append([caller, addr, receiver, operand, target])
    return result


def analyze(args):
    data = {k: (args.prior / k).read_bytes() for k in PINS}
    require(all(digest(data[k]) == value for k, value in PINS.items()), "pinned inputs")
    trace, alt = build(args)
    source = trace["methods"]
    code = bytes.fromhex(source[32]["body"])
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    text = elf.get_section_by_name(".text")
    bias = text["sh_offset"] - text["sh_addr"]
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    slots = {q: val for q, k, val in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())
             if k == 8}
    reverse = defaultdict(list)
    for location, value in slots.items():
        reverse[value].append(location)

    def native(v):
        return image[bias+v:bias+frames[v]["end"]]

    def section(name):
        sec = elf.get_section_by_name(name)
        start = sec["sh_addr"]
        end = start+sec["sh_size"]

        def read(va, n):
            require(start <= va <= end-n, name)
            offset = va+sec["sh_offset"]-start
            return image[offset:offset+n]

        return read

    relro, writable, ro = [section(s) for s in (".data.rel.ro", ".data", ".rodata")]
    for index, v in ((SUB, INTEREST), (REG, REGISTER)):
        earlier = json.loads(data[index+"/linked-comparison.json"])
        old, = [x for x in earlier["records"] if x["start"] == v]
        require(earlier["target_sha256"] == TARGET and old["sha256"] == digest(native(v)), "helper anchor")
    require(native(INTEREST) == bytes.fromhex(source[24]["body"]), "set_interest")
    census = json.loads(data[ALT+"/census.json"])
    peers = {row["start"]: row for row in census["windows"]}
    require(census["target_sha256"] == TARGET, "earlier target")
    tables, counts, owners = {}, Counter(), {}
    for addr in reverse[INTEREST]:
        table = addr-24
        require(struct.unpack("<3Q", relro(table, 24)) == (0, 24, 8) and table not in slots,
                "DefaultCallsite receiver")
        v, private = slots[table+32], slots[table+40]
        require(native(v) == code and reverse[v] == [table+32] and v not in tables, "metadata function")
        f = frames[v]
        peer = peers[private]
        off = peer["body_offset"]
        previous = data[ALT+"/bodies.bin"][off:off+14]
        require(previous == bytes.fromhex(source[40]["body"]) and digest(previous) == peer["body_sha256"]
                and peer["relocations"] == source[40]["fields"], "prior instruction alias")
        comp = compare(previous, native(private), peer["relocations"])
        require(comp["relocation_qualified"] and comp["raw_equal_bytes"] == peer["raw_equal_bytes"]
                and digest(native(private)) == peer["target_body_sha256"], "prior private_type_id bytes")
        literal = private+10+struct.unpack_from("<i", native(private), 6)[0]
        require(literal == 0x453670 and all(bytes.fromhex(s["methods"][40]["literal"]) != ro(literal, 16)
                                           for s in (trace, alt)), "TypeId negative control")
        witnesses = []
        for q in reverse[table]:
            receiver = slots[q-8]
            meta = slots[receiver]
            require(meta+72 == q and slots[meta+64] == receiver, "metadata points back to receiver and table")
            require(receiver not in owners and struct.unpack("<QQ", writable(receiver+8, 16)) == (0, 255),
                    "next, interest and registration state")
            owners[receiver] = table
            filename = slots[meta+96]
            length, = struct.unpack("<Q", relro(meta+104, 8))
            path = ro(filename, length).decode("utf-8")
            require(path.endswith(".rs") and ("/z_vendor/" in path or
                    path.startswith(("z_forks/hyper-fork/src/", "base/src/"))), "source path")
            suffix = path.split("/z_vendor/", 1)[-1]
            crate = suffix.split("/src/", 1)[0]
            counts[crate] += 1
            witnesses.append([receiver, meta, filename, suffix])
        require(witnesses, "no static Metadata links")
        for i in range(32):
            bad = bytearray(code)
            bad[i//8] ^= 1 << (i%8)
            require(bad != native(v) and digest(bad) != digest(native(v)), "bit control")
        require(code[:-1] != native(v) and code+b"\0" != native(v), "extent controls")
        tables[v] = dict(id=f"node115-callsite-raw-{v:x}", dependency="vendored-crates", start=v, end=f["end"],
                         fde=f["fde"], lsda=f["lsda"], bytes=len(code), source_body_sha256=digest(code),
                         target_body_sha256=digest(native(v)), raw_equal_bytes=len(code), relocation_bytes=0,
                         table=table, links=witnesses, peer=peer, peer_comparison=comp, controls=34)
    calls = registrations(text, frames, slots, owners)
    records, bodies = [], bytearray()
    for v, row in sorted(tables.items()):
        anchor = row["table"]
        require(calls[anchor], "no register call "+hex(v))
        row.update(source_offset=len(bodies), register_calls=calls[anchor])
        bodies.extend(code)
        records.append(row)
    require(len(tables) == 38 and len(bodies) == 152 and len(owners) == 571, "scope")
    decoded = [r for group in calls.values() for r in group]
    require(len(decoded) == 1109 and len({r[2] for r in decoded}) == 502 and
            len({r[0] for r in decoded}) == 379, "registration path counts")
    require(counts == {"h2": 266, "z_forks/hyper-fork": 160, "hyper": 118,
                       "alloy-trie": 23, "jsonrpsee-core": 3, "base": 1}, "file counts")
    aliases = sorted(v for v, f in frames.items() if v not in tables and f["end"] == v+4 and native(v) == code)
    require(not aliases, "additional raw alias")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records, inputs=PINS,
                  tracing_core_034=trace, tracing_core_036=alt, type_id_address=0x453670,
                  native_type_id=ro(0x453670, 16).hex(), paths=counts, excluded=aliases)
    print("38 FDEs, 152/152 raw bytes, 571 Metadata links,", sum(map(len, calls.values())),
          "decoded calls,", len(aliases), "excluded aliases")
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
