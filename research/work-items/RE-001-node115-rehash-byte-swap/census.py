"""Static #115 Rust core swap comparison. Run from the repository root."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

import capstone
from elftools.elf.elffile import ELFFile

sys.path.insert(0, str(Path("tools").resolve()))
from fde_extents import fde_extents

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
WINDOW_PREFIX = "node115-rehash-byte-swap-"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x1450e90, 0x14510a3
FLAGS = "rustc +1.95.0 --edition=2021 --crate-type=lib -Copt-level=3 -Coverflow-checks=yes --emit=obj"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def compile_probe(src):
    with TemporaryDirectory(dir="work") as tmp:
        path = Path(tmp) / "swap.rs"
        path.write_text(src, encoding="utf-8")
        obj = path.with_suffix(".o")
        subprocess.run([*FLAGS.split(), path, "-o", obj], check=True)
        with obj.open("rb") as stream:
            elf = ELFFile(stream)
            sym, = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                    if "8exchange17h" in s.name and s["st_info"]["type"] == "STT_FUNC"]
            section = elf.get_section(sym["st_shndx"])
            require(sym["st_value"] == 0 and sym["st_size"] == section.data_size, "partial symbol")
            require(not elf.get_section_by_name(".rela" + section.name), "unexpected relocation")
            return section.data(), elf.get_section_by_name(".eh_frame").data(), sym.name


def compare():
    node = Path("artifacts/node/115/hl-node").read_bytes()
    require(sha(node) == TARGET, "wrong node")
    frames = {f["start"]: f for f in fde_extents(node)[1]}
    frame = frames[START]
    require(frame["section"] == ".text" and frame["end"] == END and frame["lsda"] is None, "FDE")
    src = (HERE / "swap.rs").read_text(encoding="utf-8")
    first = compile_probe(src)
    require(first == compile_probe(src), "build drift")
    body, unwind, symbol = first
    target = node[START-4096:END-4096]
    require(body == target and node.count(body) == 1, "raw comparison or uniqueness")
    # CIE and FDE reside below .text, at VA == file offset. Skip the CIE backlink and PC.
    c, f = frame["cie"], frame["fde"]
    require(node[c:c+24] == unwind[:24] and node[f:f+4] == unwind[24:28]
            and node[f+12:f+20] == unwind[36:44], "leaf unwind")
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)

    def decode(va):
        stop = frames[va]["end"]
        ins = {i.address: i for i in md.disasm(node[va-4096:stop-4096], va)}
        require(sum(i.size for i in ins.values()) == stop-va, "incomplete decode")
        return ins

    ins = decode(START)
    require(ins[END-1].mnemonic == "ret", "termination")
    for i in ins.values():
        require(i.mnemonic != "call" and "rip" not in i.op_str, "external reference")
        if i.mnemonic.startswith("j"):
            require(int(i.op_str, 16) in ins, "branch boundary")
    sites = []
    for caller, load, argument, call, dest in [
            (0x14514a0, 0x1451732, "ecx, 0xd8", 0x145173a, 0x1450c00),
            (0x1451800, 0x1451a81, "ecx, 0x20", 0x1451a89, 0x1450c00),
            (0x1451b50, 0x1451dc6, "ecx, 0x14", 0x1451dce, 0x1450c00),
            (0x1450c00, 0x1450d80, "rdx, r14", 0x1450d83, START)]:
        block = decode(caller)
        if caller == 0x1450c00:
            require(block[0x1450c30].op_str == "r14, rcx", "width source")
        require(block[load].mnemonic == "mov" and block[load].op_str == argument
                and block[call].mnemonic == "call" and block[call].op_str == hex(dest), "xref")
        sites.append(dict(caller=hex(caller), load=hex(load), argument=argument,
                          call=hex(call), to=hex(dest), raw=node[load-4096:call+5-4096].hex()))
    control = compile_probe(src.replace("wide, 216", "wide, 128"))[0]
    require(len(control) != len(body) and body != target[:-1]
            and body != node[START-4095:END-4095], "extent controls")
    for j in range(len(body)):
        altered = bytearray(body)
        altered[j] ^= 1
        require(altered != target, "corruption accepted")
    record = dict(start=START, end=END, frame=frame, symbol=symbol, sites=sites,
                  instructions=len(ins), raw_equal=len(body), relocations=[],
                  target_body_sha256=sha(target), source_body_sha256=sha(body),
                  cie_hex=node[c:c+24].hex(), fde_hex=node[f:f+20].hex(),
                  rejected=dict(truncation=True, shifted=True, bit_flips=len(body),
                                width_128_bytes=len(control), width_128_sha256=sha(control)))
    report = dict(target_sha256=TARGET, rust_source_sha256=sha(src.encode()),
                  command=FLAGS + " swap.rs -o swap.o", builds=2, records=[record])
    return body, json.dumps(report, indent=2).encode() + b"\n"


def build_delta(records, bodies_sha, census_sha):
    r, = records
    code, evidence = str(HERE / "bodies.bin"), str(HERE / "census.json")
    require(bodies_sha == r["source_body_sha256"] == r["target_body_sha256"], "hash")
    w = dict(id=WINDOW_PREFIX + "1450e90", label="core::ptr::swap_nonoverlapping byte swap for rehash (20, 32, 216 bytes)",
             component="foundation", dependency="rust-core", target="node115",
             start=r["start"], end=r["end"], target_body_sha256=bodies_sha,
             source=dict(path=code, encoding="binary", offset=0, body_sha256=bodies_sha),
             source_kind="sysroot-crate rebuild", evidence=evidence,
             boundary_basis="Complete .text FDE, closed branch targets and terminal ret. Raw-equal rustc 1.95.0 exchange symbol.")
    return dict(windows=[w], evidence_sha256={code: bodies_sha, evidence: census_sha})


def register():
    from register_census_delta import register as add
    add(HERE.resolve())
    # The repository writer emits new rows inline. Route only this delta to the core shard.
    path = Path("research/byte-windows.json")
    reg = json.loads(path.read_text(encoding="utf-8"))
    shard = Path("research/byte-windows/dep-rust-core-02.json")
    require(str(shard) in reg["shards"], "missing core shard")
    doc = json.loads(shard.read_text(encoding="utf-8"))
    w = reg["windows"].pop()
    require(w["id"] == WINDOW_PREFIX + "1450e90", "unexpected delta")
    doc["windows"].append(w)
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
