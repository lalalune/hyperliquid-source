"""Run from repository root. Static comparison only. Python 3.11+."""
import csv
import hashlib
import io
import json
import re
import struct
import subprocess
import sys
import tarfile
import tomllib
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64, CS_GRP_JUMP
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_RIP
from elftools.elf.elffile import ELFFile

P = Path(__file__).resolve().parent
WORK = Path("work/addrproof")
WORK.mkdir(exist_ok=True)
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CRATE = "1b5d307320b3181d6d7954e663bd7c774a838b8220fe0593c86d9fb09f498b4b"
RUST = ["rustc", "+1.95.0"]
MD = Cs(CS_ARCH_X86, CS_MODE_64)
MD.detail = True
if not __debug__:
    sys.exit("Assertions required")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def rust(*args):
    return subprocess.check_output(RUST + list(args), text=True).strip()


def section(elf, name):
    s = elf.get_section_by_name(name)
    return s["sh_addr"], s.data()


def locations(elf):
    ro, strings = section(elf, ".rodata")
    base, data = section(elf, ".data.rel.ro")
    paths = {ro + m.start(): m.group() for m in re.finditer(
        rb"/rust/deps/addr2line-0\.25\.1/src/\w+\.rs", strings)}
    rel = {va: value for va, kind, value in struct.iter_unpack(
        "<QQq", section(elf, ".rela.dyn")[1]) if kind == 8}
    records = {}
    for va, value in rel.items():
        if value in paths:
            length, line, col = struct.unpack_from("<QII", data, va - base + 8)
            assert base <= va <= base + len(data) - 24 and length == len(paths[value])
            records[va] = (paths[value].decode().split("/")[-1], line, col)
    assert len(paths) == 3 and len(records) == len(set(records.values())) == 10
    return paths, records, rel


def references(elf, records):
    base, code = section(elf, ".text")
    refs = {}
    # Candidate RIP LEAs. Decode again from the enclosing start before credit.
    for m in re.finditer(rb"(?=[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d])", code):
        pos = m.start()
        dest = base + pos + 7 + struct.unpack_from("<i", code, pos + 3)[0]
        if dest in records:
            refs[base + pos] = dest
    assert set(refs.values()) == set(records) and len(refs) == 11
    return refs


def decode(elf, start, size):
    base, code = section(elf, ".text")
    body = code[start-base:start-base+size]
    ins = {i.address: i for i in MD.disasm(body, start)}
    assert sum(i.size for i in ins.values()) == size
    for i in ins.values():
        if i.group(CS_GRP_JUMP) and i.operands[0].type == X86_OP_IMM:
            dest = i.operands[0].imm
            if start <= dest < start + size:
                assert dest in ins
    return body, ins


def target_functions(elf, refs):
    base, frame = section(elf, ".eh_frame")
    result = {}
    with open("work/index/node-115-fde.tsv") as f:
        for row in csv.DictReader(f, delimiter="\t"):
            start, size = int(row["start_va"], 16), int(row["size"])
            if not any(start <= ip < start + size for ip in refs):
                continue
            va = int(row["fde_va"], 16)
            length, cie, delta, span = struct.unpack_from("<IIiI", frame, va-base)
            assert va+4-cie == int(row["cie_va"], 16)
            assert 16 <= length and va+8+delta == start and span == size
            result[start] = decode(elf, start, size)
    return result


def probe_functions(elf, refs):
    result = {}
    for sym in elf.get_section_by_name(".symtab").iter_symbols():
        start, size = sym["st_value"], sym["st_size"]
        if sym["st_info"]["type"] == "STT_FUNC" and any(
                start <= ip < start + size for ip in refs):
            result[start] = decode(elf, start, size)
    return result


def group(functions, refs, records):
    groups = {}
    for start, (_, ins) in functions.items():
        hits = []
        for ip, va in refs.items():
            if ip in ins:
                i = ins[ip]
                assert i.mnemonic == "lea" and i.operands[1].mem.base == X86_REG_RIP
                assert ip + i.size + i.disp == va
                hits.append((records[va], i.reg_name(i.operands[0].reg)))
        assert hits and tuple(hits) not in groups
        groups[tuple(hits)] = start
    assert len(groups) == 6 and sum(map(len, groups)) == 11
    return groups


def compare(start, peer, node_fn, probe_fn, node_rel, probe_rel, records, other, names):
    actual, ins = node_fn
    built, decoded = probe_fn
    assert len(actual) == len(built)
    # Predeclared peer bindings. No target instruction bytes supply operands.
    direct = {"LazyFunctions": 0x5c692a0, "LazyLines": 0x5c6a1a0,
              "LazyFunction<": 0x5c68a40}
    slots = {"Lines>::find_location": (0x64df618, 0x141c267),
             "core::panicking::panic_bounds_check": (0x64df620, 0x1680cbf)}
    by_location = {v: k for k, v in records.items()}
    patched = bytearray(built)
    count = 0
    for ip, i in decoded.items():
        off = ip - peer
        assert start + off in ins
        if i.mnemonic == "call" and i.operands[0].type == X86_OP_IMM:
            name = names[i.operands[0].imm]
            dest, = [v for k, v in direct.items() if k in name]
            field = i.imm_offset
        elif i.disp_size and any(o.mem.base == X86_REG_RIP for o in i.operands if o.type == X86_OP_MEM):
            addr = ip + i.size + i.disp
            if i.mnemonic == "lea":
                dest = by_location[other[addr]]
            else:
                assert i.mnemonic == "call"
                name = names[probe_rel[addr]]
                (dest, callee), = [v for k, v in slots.items() if k in name]
                assert node_rel[dest] == callee
            field = i.disp_offset
        else:
            continue
        assert i.size - field == 4
        struct.pack_into("<i", patched, off + field, dest - (start + off + i.size))
        count += 1
    assert patched == actual, hex(start)
    print(f"linked {start:#x} bytes={len(actual)} raw_diff={sum(a!=b for a,b in zip(actual,built))}"
          f" disp32={count} residual=0 sha256={digest(actual)}")
    return count


def main():
    vendor = json.loads((P.parent/"RE-002-node115-vendor-inventory/inventory.json").read_text())
    assert vendor["target"]["sha256"] == SHA and "addr2line" not in json.dumps(vendor)
    facts = json.loads((P.parent/"RE-002-build-provenance/provenance-115.json").read_text())["facts"]
    fact, = [x for x in facts if x["value"] == {"name": "addr2line", "version": "0.25.1"}]
    raw = Path(vendor["target"]["path"]).read_bytes()
    assert digest(raw) == SHA
    node = ELFFile(io.BytesIO(raw))
    paths, records, rel = locations(node)
    assert min(paths) == int(fact["evidence"]["file_offset"], 16)
    assert fact["evidence"]["occurrences"] == len(paths)
    version = rust("-V")
    assert version.replace("rustc ", "rustc version ").encode() in section(node, ".comment")[1]
    lib = Path(rust("--print", "sysroot"))/"lib/rustlib/src/rust/library"
    lock = tomllib.loads((lib/"Cargo.lock").read_text())
    package, = [p for p in lock["package"] if p["name"] == "addr2line"]
    assert package["version"] == "0.25.1" and package["checksum"] == CRATE
    archive = (WORK/"addr.crate").read_bytes()
    assert digest(archive) == CRATE
    rlib, = Path(rust("--print", "target-libdir")).glob("libstd-*.rlib")
    print("node", SHA, version, rlib.name, digest(rlib.read_bytes()))
    print("addr2line", package["version"], CRATE)
    tokens = {156: "self.sequences", 166: "sequence.rows", 184: "functions.addresses",
              185: "functions.functions", 453: "self.units", 353: "inlined_addresses",
              354: "self.inlined_functions", 205: "unwrap", 434: "[pos..]", 299: "[i - 1]"}
    with tarfile.open(fileobj=io.BytesIO(archive)) as src:
        for va, (file, line, col) in records.items():
            text = src.extractfile("addr2line-0.25.1/src/"+file).read().decode().splitlines()[line-1]
            assert text[col-1:].startswith(tokens[line])
            print(f"{va:#x} -> {rel[va]:#x} {file}:{line}:{col} {tokens[line]}")
    binary = WORK/"probe"
    rust("-O", "-Clto=thin", "-Ccodegen-units=2", str(P/"probe.rs"), "-o", str(binary))
    probe = ELFFile(io.BytesIO(binary.read_bytes()))
    _, other, prel = locations(probe)
    assert set(records.values()) == set(other.values())
    refs, pref = references(node, records), references(probe, other)
    nf, pf = target_functions(node, refs), probe_functions(probe, pref)
    # Check the external bindings against existing catalogue bodies independently.
    peers = {0x1680cbf, 0x5c68a40, 0x5c692a0, 0x5c6a1a0}
    windows = json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
    for va, (body, _) in target_functions(node, peers).items():
        assert any(w["start"] == va and w["target_body_sha256"] == digest(body)
                   for w in windows)
        print(f"peer {va:#x} bytes={len(body)} sha256={digest(body)}")
        peers.remove(va)
    assert not peers
    ng, pg = group(nf, refs, records), group(pf, pref, other)
    assert ng.keys() == pg.keys()
    nm = subprocess.check_output(["nm", "-C", str(binary)], text=True)
    names = {int(a, 16): n for a, n in re.findall(r"^([0-9a-f]+) [tT] (.+)$", nm, re.M)}
    counts = []
    for key, start in ng.items():
        peer = pg[key]
        size = len(nf[start][0])
        print(f"fde {start:#x} node/probe={size}/{len(pf[peer][0])}",
              " ".join(f"{ip:#x}->{va:#x}" for ip, va in refs.items() if ip in nf[start][1]))
        if start in (0x141c267, 0x5c80c60):
            counts.append(compare(start, peer, nf[start], pf[peer], rel, prel, records, other, names))
    assert sorted(counts) == [3, 8]
    # Swap two valid Location references while retaining the complete coordinate set.
    bad = bytearray(raw)
    data = node.get_section_by_name(".data.rel.ro")
    pos = data["sh_offset"] + 0x64c30c8 - data["sh_addr"] + 16
    bad[pos:pos+8], bad[pos+24:pos+32] = bad[pos+24:pos+32], bad[pos:pos+8]
    _, corrupt, _ = locations(ELFFile(io.BytesIO(bad)))
    assert set(corrupt.values()) == set(other.values())
    assert group(nf, refs, corrupt).keys() != pg.keys()
    unit = 0x5c80c60
    peer = pg[next(k for k in ng if ng[k] == unit)]
    try:
        compare(unit, peer, nf[unit], pf[peer], rel, prel, corrupt, other, names)
    except AssertionError as error:
        assert error.args == (hex(unit),)
    else:
        raise AssertionError("swapped coordinates unexpectedly linked")
    print("PASS swapped unit.rs:184/185 payloads rejected by ordered xrefs and relink")


if __name__ == "__main__":
    main()
