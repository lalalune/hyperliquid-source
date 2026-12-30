"""Rebuild and verify the node #115 gossip priority field visitor offline."""
from bisect import bisect_right
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
MODEL = Path("src/node115-staking-field-visitors/src/lib.rs")
NODE = Path("artifacts/node/115/hl-node")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1839920, 0x18399ff
WINDOW_PREFIX = "node115-gossip-priority-keys-"
RUSTC = "rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes".split()


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build(source):
    with TemporaryDirectory(dir="work") as directory:
        temp = Path(directory)
        lib = temp / "libmodel.rlib"
        obj = temp / "keys.o"
        rust = temp / "keys.rs"
        rust.write_text(source, encoding="utf-8")
        subprocess.run([*RUSTC, "--crate-name=model", "--crate-type=rlib", MODEL, "-o", lib], check=True)
        subprocess.run([*RUSTC, "--crate-type=lib", "--extern", f"model={lib}",
                        "--emit=obj", rust, "-o", obj], check=True)
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if "11visit_bytes17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
            section = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "partial symbol")
            require(not elf.get_section_by_name(".rela" + section.name), "visitor relocations")
            table = elf.get_section_by_name(".symtab")
            pc, = [r["r_offset"] for r in elf.get_section_by_name(".rela.eh_frame").iter_relocations()
                   if table.get_symbol(r["r_info_sym"])["st_shndx"] == sym["st_shndx"]]
            unwind = elf.get_section_by_name(".eh_frame").data()
            return section.data(), sym.name, unwind[:24], unwind[pc-8:pc+12]


def trace(node, frames):
    starts = sorted(frames)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cache, sites = {}, []

    def at(va):
        start = starts[bisect_right(starts, va)-1]
        if start not in cache:
            end = frames[start]["end"]
            cache[start] = {i.address: i for i in md.disasm(node[start-4096:end-4096], start)}
        i = cache[start][va]
        sites.append([hex(start), hex(va), i.bytes.hex(), i.mnemonic, i.op_str])
        return i

    def rip(va):
        i = at(va)
        return va + i.size + struct.unpack_from("<i", i.bytes, i.disp_offset)[0]

    md.detail = True
    for site, dst in [(0x2aec55f, 0x2c7e4d0), (0x2cb7b7f, 0x2c7e4d0),
                      (0x2c7e65a, 0x26a3930), (0x26a3c0c, 0x1bb2790),
                      (0x1bb2e84, START), (0x1bb2f94, START)]:
        i = at(site)
        require(i.mnemonic == "call" and i.op_str == hex(dst), hex(site))
    with NODE.open("rb") as stream:
        elf = ELFFile(stream)
        locations = {r["r_offset"] for r in elf.get_section_by_name(".rela.dyn").iter_relocations()
                     if r["r_info_type"] == 8 and r["r_addend"] == 0x44aca3}
        require(node[0x44aca3:0x44acb3] == b"node/src/node.rs", "source path")
        for site in (0x2aec55f, 0x2cb7b7f):
            for delta, line, col in [(-23, 303, 96), (15, 302, 52)]:
                loc = rip(site+delta)
                require(loc in locations and struct.unpack_from("<QII", node, next(elf.address_offsets(loc))+8)
                        == (16, line, col), "node.rs location")
            label = rip(site+8)
            require(node[label:label+27] == b"node_gossip_priority_config", "config label")
            require(at(site-16).op_str.split(", ")[1] == at(site+30).op_str.split(", ")[1], "stack slot")
            require(at(site+38).op_str == "ecx, 0x1b" and at(site+48).op_str == "0x2502f40", "handoff")
    for va, key in [(0x1bb3996, b"enabled"), (0x1bb39d7, b"ip_to_override_index")]:
        pos = rip(va)
        require(node[pos:pos+len(key)] == key, "duplicate field name")
    require(at(0x1bb2e89).op_str == "byte ptr [rsp], 9" and at(0x1bb2f78).op_str == "edx, ecx", "ABI")
    return sites


def compare():
    node = NODE.read_bytes()
    require(sha(node) == TARGET, "wrong digest")
    frames = {f["start"]: f for f in fde_extents(node)[1]}
    frame = frames[START]
    require(frame["end"] == END and frame["section"] == ".text" and frame["lsda"] is None, "extent")
    sites = trace(node, frames)
    source = (HERE / "keys.rs").read_text(encoding="utf-8")
    first = build(source)
    require(first == build(source), "non-deterministic")
    body, name, cie, fde = first
    c, f = frame["cie"], frame["fde"]
    require(node[c:c+24] == cie and node[f:f+4] == fde[:4] and node[f+12:f+20] == fde[12:], "CFI")
    target = node[START-4096:END-4096]
    require(body == target, "raw equality")
    twin = frames[0x4811c40]
    require(node.count(body) == 2 and node[twin["start"]-4096:twin["end"]-4096] == body, "twin")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    ins = {i.address: i for i in md.disasm(body, START)}
    require(sum(i.size for i in ins.values()) == len(body) and ins[END-1].mnemonic == "ret", "decode")
    for i in ins.values():
        require(i.mnemonic != "call" and "rip" not in i.op_str, "external reference")
        if i.mnemonic.startswith("j"):
            require(int(i.op_str, 16) in ins, "branch")
    wrong = build(source.replace("override_index", "override_indeX"))[0]
    require(len(wrong) == len(body) and wrong != target, "case control")
    require(body != target[1:] and body != node[START-4095:END-4095], "boundary controls")
    for offset in range(len(body)):
        corrupt = bytearray(body)
        corrupt[offset] ^= 1
        require(corrupt != target, "corruption")
    record = dict(start=START, end=END, frame=frame, symbol=name, instructions=len(ins),
                  sites=sites, excluded_twin=twin, raw_equal=len(body), relocations=[], target_body_sha256=sha(target),
                  source_body_sha256=sha(body), cie_hex=cie.hex(), target_fde_hex=node[f:f+20].hex(),
                  object_fde_hex=fde.hex(), rejected=dict(shift=True, truncation=True, flips=len(body),
                  case_change_offsets=[i for i in range(len(body)) if wrong[i] != target[i]]))
    report = dict(target_sha256=TARGET, source_sha256=sha(source.encode()), model_sha256=sha(MODEL.read_bytes()),
                  builds=2, records=[record])
    return body, json.dumps(report, indent=2).encode() + b"\n"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    code, evidence = str(HERE / "bodies.bin"), str(HERE / "census.json")
    require(bodies_sha == r["source_body_sha256"] == r["target_body_sha256"], "hash")
    row = dict(id=WINDOW_PREFIX + "1839920", label="Gossip priority MessagePack byte-key visitor (0x1839920)",
               component="node-runtime", target="node115", start=r["start"], end=r["end"],
               target_body_sha256=bodies_sha, evidence=evidence,
               source=dict(path=code, encoding="binary", offset=0, body_sha256=bodies_sha),
               source_kind="first-party clean-room rebuild",
               boundary_basis="Complete .text FDE, closed branch targets and two reader calls. Raw-equal rustc 1.95.0 visitor.")
    return dict(windows=[row], evidence_sha256={code: bodies_sha, evidence: census_sha})


def register():
    from register_census_delta import register as add
    add(HERE.resolve())
    path = Path("research/byte-windows.json")
    reg = json.loads(path.read_text(encoding="utf-8"))
    shard = Path("research/byte-windows/fp-node-runtime.json")
    require(str(shard) in reg["shards"], "missing node-runtime shard")
    doc = json.loads(shard.read_text(encoding="utf-8"))
    row = reg["windows"].pop()
    require(row["id"] == WINDOW_PREFIX + "1839920", "unexpected delta")
    doc["windows"].append(row)
    for file, payload in [(shard, doc), (path, reg)]:
        file.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")


if __name__ == "__main__":
    body, report = compare()
    for name, content in [("bodies.bin", body), ("census.json", report)]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        require(content == (HERE / name).read_bytes(), "stale " + name)
    if "--register" in sys.argv:
        register()
    print("node115", TARGET, "raw", len(body), "of", END-START, sha(body))
