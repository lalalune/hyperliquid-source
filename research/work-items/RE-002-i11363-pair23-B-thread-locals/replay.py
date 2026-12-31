"""Link static TLS from retained object sections and compare the entire #115 .tdata."""
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import argparse
import json
import mmap
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

sys.path.insert(0, "tools")
from fde_extents import eh_frame_records

HERE = Path(__file__).resolve().parent
P = "research/work-items/" + HERE.name + "/"
TARGET = "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
ORDER = ("held", "std", "tokio", "tracing", "rocksdb", "jemalloc")
# Unique symbol fragment, label, dependency, FDE start, instruction VA, supporting work item.
SYMBOLS = [
    ("4held4HELD", "held::HELD", None, 0x154d330, 0x154d334, "held-helper-link"),
    ("5DUMMY", "std::sync::mpmc::waker::current_thread_id::DUMMY", "rust-std", 0x5c82fd0, 0x5c8307f, "elf-std-tls"),
    ("5DTORS", "std::sys::thread_local::destructors::list::DTORS", "rust-std", 0x5ca0d20, 0x5ca0d5e, "elf-std-tls"),
    ("7context7CONTEXT", "tokio::runtime::context::CONTEXT", "vendored-crates", 0x5cfd6a0, 0x5cfd724, "tokio-context-link"),
    ("13CURRENT_STATE", "tracing_core::dispatcher::CURRENT_STATE", "vendored-crates", 0x5d00300, 0x5d00327, "tracing-dispatch-link"),
    ("10perf_level", "rocksdb::perf_level", "native-libraries", 0x5d451e0, 0x5d45244, "rocksdb-snappy-text-tail"),
    ("_rjem_je_tsd_tls", "_rjem_je_tsd_tls", "native-libraries", 0x63ef810, 0x63ef86e, "RE-001-i11363-w16-jemalloc-tls-initializer"),
]


def digest(data):
    return sha256(data).hexdigest()


def require(ok, why):
    if not ok:
        raise ValueError(why)


def dump(data):
    return (json.dumps(data, indent=2) + "\n").encode()


def link(lld, dest, order):
    subprocess.run([lld, "-flavor", "gnu", "-m", "elf_x86_64", "--entry=0", "-o", dest,
                    *(HERE/"inputs"/(n + ".rel") for n in order)], check=True)
    elf = ELFFile(BytesIO(dest.read_bytes()))
    data = elf.get_section_by_name(".tdata")
    require(data["sh_type"] == "SHT_PROGBITS" and data["sh_flags"] == 0x403, "TLS section")
    syms = sorted((s["st_value"], s["st_size"], s.name) for s in elf.get_section_by_name(".symtab").iter_symbols()
                  if s["st_info"]["type"] == "STT_TLS" and elf.get_section(s["st_shndx"]).name == ".tdata")
    return data.data(), syms


def reference(raw, text, frames, fde, site):
    start = text["sh_offset"] + fde - text["sh_addr"]
    body = raw[start:start+frames[fde]-fde]
    # Decode from the beginning of the actual FDE, rejecting a mid-instruction site.
    cs = Cs(CS_ARCH_X86, CS_MODE_64)
    cs.detail = True
    ins = next(i for i in cs.disasm(body, fde) if i.address == site)
    if ins.mnemonic == "mov" and ins.imm_size == 4:
        at = ins.imm_offset
    else:
        require(ins.disp_size == 4 and ins.mnemonic in ("lea", "cmp", "mov"), "TLS field")
        at = ins.disp_offset
    return dict(fde_start=hex(fde), fde_end=hex(frames[fde]), body_sha256=digest(body),
                site=hex(site), instruction=ins.mnemonic+" "+ins.op_str, raw=ins.bytes.hex(),
                field_offset=at, tpoff=struct.unpack_from("<i", ins.bytes, at)[0])


def evaluate(raw, data, syms, alt, files):
    require(digest(raw) == SHA, "wrong #115 artifact")
    node = ELFFile(raw)
    tls, = (s for s in node.iter_segments() if s["p_type"] == "PT_TLS")
    td, tb, text = [node.get_section_by_name(name) for name in (".tdata", ".tbss", ".text")]
    total = tls["p_memsz"]
    require((tls["p_filesz"], total, tls["p_align"]) == (2848, 4480, 16), "PT_TLS geometry")
    require(td["sh_addr"] == tls["p_vaddr"] == 0x63f2ba0 and td["sh_offset"] == tls["p_offset"] == 0x63f0ba0
            and td["sh_size"] == tls["p_filesz"] and td["sh_type"] == "SHT_PROGBITS"
            and td["sh_flags"] == 0x403 and td["sh_addralign"] == 8, ".tdata bounds")
    require(tb["sh_type"] == "SHT_NOBITS" and tb["sh_addr"] == td["sh_addr"] + len(data)
            and tb["sh_size"] == total - len(data) and tb["sh_addralign"] == 16, ".tbss bounds")
    target = td.data()
    require(data == target, "raw initializer mismatch")
    frames = {r["start"]:r["end"] for r in eh_frame_records(raw)[1]}
    groups = []
    cursor = 0
    for (pos, size, symbol), (key, label, dep, fde, site, prior) in zip(syms, SYMBOLS, strict=True):
        require(key in symbol and size > 0 and pos >= cursor, "linker symbol order")
        if pos != cursor:
            require(pos-cursor == 7 and pos % 8 == 0 and not any(data[cursor:pos]), "linker alignment")
            groups.append(dict(offset=cursor, size=pos-cursor, label="LLD alignment before "+label, dependency=dep))
        ref = reference(raw, text, frames, fde, site)
        require(ref["tpoff"] == pos - total, "instruction contradicts symbol position")
        groups.append(dict(offset=pos, size=size, label=label, symbol=symbol, dependency=dep,
                           witness=ref, prior=prior if prior.startswith("RE-") else "RE-002-node115-"+prior))
        cursor = pos+size
    require(cursor == len(data), "unaccounted tail")
    words = []
    for pos in range(0, len(data), 8):
        value = struct.unpack_from("<Q", data, pos)[0]
        if value:
            owner, = [r for r in groups if r["offset"] <= pos < r["offset"]+r["size"]]
            require(all(i < owner["offset"] + owner["size"] or not data[i] for i in range(pos, pos+8)),
                    "multiple owners in one word")
            words.append(dict(offset=pos, value=hex(value), symbol=owner["label"]))
    require(len(words) == 34 and sum(bool(v) for v in data) == 38, "word census")
    diff = [i for i, (x, y) in enumerate(zip(alt, target, strict=True)) if x != y]
    require(diff, "input order control")
    for i in range(len(data)):
        bad = bytearray(data)
        bad[i] ^= 1
        require(bad != target, "accepted corrupted byte")
    return dict(target_sha256=SHA, section=".tdata", file_offset=td["sh_offset"], va=td["sh_addr"],
                file_bytes=len(target), source_sha256=digest(data), target_section_sha256=digest(target),
                raw_equal_bytes=len(data), normalized_only_bytes=0, masks=[], tbss_nobits_bytes=tb["sh_size"],
                inputs=files, groups=groups, nonzero_words=words, nonzero_bytes=38,
                controls=dict(rejected_bit_flips=len(data), swapped_first_two_sha256=digest(alt),
                              swapped_first_two_differences=diff))


def candidate(data, ev):
    windows = []
    for row in ev["groups"]:
        pos, size = row["offset"], row["size"]
        h = digest(data[pos:pos+size])
        w = dict(id="node115-tdata-"+format(ev["va"]+pos, "x"), target="node115", component="foundation",
                 section=".tdata", address=ev["va"]+pos, size=size, target_body_sha256=h,
                 source_kind="LLD link of isolated compiled TLS initializers", label=row["label"],
                 boundary_basis="STT_TLS symbol extent" if "symbol" in row else "LLD gap before 8-aligned STT_TLS symbol",
                 evidence=P+"evidence.json", relocations=None,
                 source=dict(path=P+"tdata.bin", encoding="binary", offset=pos, length=size, body_sha256=h))
        if row["dependency"]:
            w["dependency"] = row["dependency"]
        windows.append(w)
    return dict(schema_version=1, targets={"node115":dict(path=TARGET, sha256=SHA)}, windows=[],
                evidence_sha256={P+"tdata.bin":digest(data), P+"evidence.json":digest(dump(ev))},
                data_windows=windows)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    host = Path(subprocess.check_output(["rustc", "+1.95.0", "--print", "target-libdir"], text=True).strip())
    lld = host.parent / "bin/rust-lld"
    files = []
    for name in ORDER:
        path = HERE/"inputs"/(name+".rel")
        blob = path.read_bytes()
        obj = ELFFile(BytesIO(blob))
        require(obj["e_machine"] == "EM_X86_64" and obj["e_type"] == "ET_REL", "object type")
        require(not any(s["sh_type"] in ("SHT_REL","SHT_RELA") for s in obj.iter_sections()), "input fixup")
        files.append(dict(input=path.name, sha256=digest(blob)))
    with TemporaryDirectory() as d:
        data, syms = link(lld, Path(d)/"one", ORDER)
        require((data, syms) == link(lld, Path(d)/"two", ORDER), "second link")
        alt, _ = link(lld, Path(d)/"swapped", (ORDER[1], ORDER[0], *ORDER[2:]))
    with open(TARGET, "rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as raw:
        ev = evaluate(raw, data, syms, alt, files)
    for name, expected in [("tdata.bin", data), ("evidence.json", dump(ev)), ("candidate.json", dump(candidate(data, ev)))]:
        if args.write:
            (HERE/name).write_bytes(expected)
        require((HERE/name).read_bytes() == expected, "saved result differs: " + name)
    print(HERE.name, SHA, flush=True)
    print("Seven STT_TLS symbols and two alignment gaps. Two links agree.", flush=True)
    print("Raw .tdata: 2848/2848, 34 nonzero words, 38 nonzero bytes,", digest(data), flush=True)
    print("No masks. Rejected 2848 bit flips. Swapped inputs differ at", ev["controls"]["swapped_first_two_differences"], flush=True)
    print("Excluded 1632 NOBITS bytes.", flush=True)


if __name__ == "__main__":
    main()
