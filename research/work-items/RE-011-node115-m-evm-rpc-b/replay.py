"""Offline ELF comparison. Run from repository root, Python 3 with assertions."""
import csv
import json
import struct
import subprocess
import tempfile
from hashlib import sha256
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
packet = Path(__file__).resolve().parent.relative_to(Path.cwd().resolve())
target = Path("artifacts/node/115/hl-node")
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
assert sha256(target.read_bytes()).hexdigest() == digest
start, end = 0x2745310, 0x2745472
with open("work/index/node-115-fde.tsv") as f:
    row, = (r for r in csv.DictReader(f, delimiter="\t") if r["start_va"] == hex(start))
assert int(row["end_va"], 16) == end and row["fde_va"] == "0xd517f0"


def read(elf, section, addr, size):
    s = elf.get_section_by_name(section)
    off = addr - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    elf.stream.seek(s["sh_offset"] + off)
    return elf.stream.read(size)


def dynamic(elf):
    assert elf["e_machine"] == "EM_X86_64" and elf["e_type"] == "ET_DYN"
    data = elf.get_section_by_name(".rela.dyn").data()
    return list(struct.iter_unpack("<QQq", data))


def slots(entries, base, size):
    return sorted((a-base, t, c) for a, t, c in entries if base <= a < base+size)


def decode(elf, body, refs):
    assert [(o,t) for o,t,c in refs] == [(i,8) for i in range(0,len(body),16)]
    result = []
    for off, _, addr in refs:
        ptr, n = struct.unpack_from("<QQ", body, off)
        assert ptr == 0 and 0 < n < 64
        result.append(read(elf, ".rodata", addr, n))
    return result


with tempfile.TemporaryDirectory(dir="work") as tmp, target.open("rb") as stream:
    obj, so = [Path(tmp)/n for n in ("fields.o", "fields.so")]
    rust = ["rustc", "+1.95.0"]
    root = subprocess.check_output(rust+["--print","sysroot"], text=True).strip()
    linker = Path(root)/"lib/rustlib/x86_64-unknown-linux-gnu/bin/rust-lld"
    subprocess.run(rust+["--crate-type=lib","--emit=obj","-O","-Crelocation-model=pic",
                         packet/"fields.rs","-o",obj], check=True)
    subprocess.run([linker,"-flavor","gnu","-shared","-Bsymbolic",obj,"-o",so],check=True)
    with so.open("rb") as linked:
        ours = ELFFile(linked)
        sym, = ours.get_section_by_name(".symtab").get_symbol_by_name("ACCOUNT_OVERRIDE_FIELDS")
        base, size = sym["st_value"], sym["st_size"]
        built = read(ours,".data.rel.ro",base,size)
        local = slots(dynamic(ours),base,size)
        strings = decode(ours,built,local)
    node = ELFFile(stream)
    code = read(node,".text",start,end-start)
    ins = {i.address:i for i in Cs(CS_ARCH_X86, CS_MODE_64).disasm(code,start)}
    assert sum(i.size for i in ins.values()) == end-start
    lea = ins[0x274543c]
    assert lea.bytes[:3] == bytes.fromhex("4c8d05") and lea.size == 7
    address = lea.address + lea.size + struct.unpack_from("<i",lea.bytes,3)[0]
    count = ins[0x2745443]
    assert count.bytes[0] == 0xb9 and size == 16*int.from_bytes(count.bytes[1:],"little")
    assert address == 0x643add0 and size == 112
    entries = dynamic(node)
    refs = slots(entries,address,size)
    raw = read(node,".data.rel.ro",address,size)
    assert raw == built and decode(node,raw,refs) == strings

    def matches(body, reloc):
        try:
            return body == built and decode(node,body,reloc) == strings
        except AssertionError:
            return False

    controls = []
    for delta in (-16,16):
        at = address + delta
        assert not matches(read(node,".data.rel.ro",at,size),slots(entries,at,size))
        controls.append(f"reject table {hex(at)}")
    for i,(off,t,c) in enumerate(refs):
        wrong = refs.copy()
        wrong[i] = (off,t,c+1)
        assert not matches(raw,wrong)
        assert not matches(raw,refs[:i]+refs[i+1:])
        bad = bytearray(raw)
        bad[off+8] ^= 1
        assert not matches(bad,refs)
    controls.append("reject all seven pointer+1, seven missing RELA, seven length flips")
    swapped = refs[:-2]+[(refs[-2][0],8,refs[-1][2]),(refs[-1][0],8,refs[-2][2])]
    assert not matches(raw,swapped)
    controls.append("reject equal-length alias pointer swap with unchanged table bytes")
    records = dict(target_sha256=digest, visitor=hex(start), end=hex(end),
                   xref=code[0x274543c-start:0x2745459-start].hex(),
                   target_va=hex(address), linked_va=hex(base), target_hex=raw.hex(),
                   linked_hex=built.hex(), controls=controls,
                   relocations=[dict(offset=o,width=8,kind=t,addend=c) for o,t,c in refs],
                   linked_rela=local, strings=[s.decode() for s in strings])
    h = sha256(built).hexdigest()
    evidence = str(packet/"records.json")
    window = dict(id="node115-evm-rpc-account-override-fields-643add0",target="node115",
                  component="evm-rpc",label="AccountOverride unknown-field names",
                  section=".data.rel.ro",address=address,size=size,target_body_sha256=h,
                  source=dict(path=str(packet/"fields.bin"),encoding="binary",offset=0,
                              length=size,body_sha256=h),
                  source_kind="rustc 1.95.0 linked static array of str slices",
                  boundary_basis="Rebuilt symbol extent and visitor LEA with count seven",
                  evidence=evidence, relocations=dict(path=evidence,pointer=["relocations"]))
    candidate = dict(schema_version=1,windows=[],data_windows=[window])
    for name, data in [("fields.bin",built),("records.json",records),("candidate.json",candidate)]:
        output = packet/name
        value = data if isinstance(data,bytes) else (json.dumps(data,indent=2, sort_keys=True)+"\n").encode()
        assert output.read_bytes() == value, name
    print(hex(address),size,h,strings,controls)
