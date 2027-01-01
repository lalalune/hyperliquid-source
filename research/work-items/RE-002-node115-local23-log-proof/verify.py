"""Static RE-002 replay. Run from repository root with Python assertions on."""
import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile

from elftools.elf.elffile import ELFFile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

if not __debug__:
    raise SystemExit("assertions required")
node = Path("src/hl-node")
vendor = node / "vendor/log-0.4.35"
work = Path("research/work-items")
fmt, caller = 0x4735b00, 0x47385a0
sha = lambda b: hashlib.sha256(b).hexdigest()
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
binary = Path("artifacts/node/115/hl-node").read_bytes()
assert sha(binary) == digest
print("node115", digest)
for marker in (b"z_vendor/log/", b"z_vendor/log4rs/", b"z_forks/log/", b"add_cert error: "):
    print("literal", repr(marker), binary.count(marker))
elf = ELFFile(io.BytesIO(binary))
assert elf["e_machine"] == "EM_X86_64"


def region(name, va, size):
    s = elf.get_section_by_name(name)
    off = va - s["sh_addr"]
    assert 0 <= off <= s["sh_size"] - size
    pos = s["sh_offset"] + off
    return binary[pos:pos+size]


def fde(va, size):
    with open("work/index/node-115-fde.tsv") as f:
        row = next(l.split() for l in f if l.startswith(hex(va) + "\t"))
    addr = int(row[4], 16)
    length, cie, pc, span = struct.unpack("<IIiI", region(".eh_frame", addr, 16))
    assert length >= 12 and addr+4-cie == int(row[5], 16)
    assert addr+8+pc == va and span == size == int(row[2])
    print("FDE", hex(addr), hex(va), span)
    return region(".text", va, size)


files = {x.relative_to(vendor).as_posix(): x.read_bytes()
         for x in sorted(vendor.rglob("*")) if x.is_file()}
tree = sha(b"".join(k.encode()+b"\0"+hashlib.sha256(v).digest() for k, v in files.items()))
assert tree == "52e77aaa79349940a92b9f85b068e7eafdbaa54a046b8f459bdc5633d2e4363c"
print("vendor", len(files), tree)
if "--archives" in sys.argv:
    for crate, checksum in [
        ("log-0.4.35", "5d15f86d12da44cd8d4ec3c73984537eb7f4cadcb9776a575a0a8a05ca11005c"),
        ("log4rs-1.3.0", "0816135ae15bd0391cf284eab37e6e3ee0a6ee63d2ceeb659862bd8d0a984ca6"),
    ]:
        path = next(sorted(Path.home().glob(".cargo/registry/cache/*/"+crate+".crate")))
        data = path.read_bytes()
        assert sha(data) == checksum
        with tarfile.open(fileobj=io.BytesIO(data)) as ar:
            if crate == vendor.name:
                upstream = {m.name.split("/", 1)[1]: ar.extractfile(m).read()
                            for m in ar if m.isfile()}
                del upstream["Cargo.lock"]
                assert files == upstream
            else:
                src = ar.extractfile(crate+"/src/encode/pattern/mod.rs").read()
                assert b'FormattedChunk::Level => write!(w, "{}", record.level())' in src
        print("archive", crate, checksum)

features = subprocess.check_output(
    ["cargo", "+1.95.0", "tree", "--frozen", "-i", "log", "-e", "features"],
    cwd=node, text=True)
assert 'log v0.4.35 ('+str(vendor.resolve())+')' in features
assert [s.split('"')[1] for s in features.splitlines() if 'log feature "' in s] == ["default"]
assert "native-tls v0.2.12" in features
assert 'native_tls::TlsConnector::builder()' in (node/"src/tls_client.rs").read_text()
assert 'debug!("add_cert error: {:?}", err)' in (node/"vendor/native-tls-0.2.12/src/imp/openssl.rs").read_text()
print("native-tls 0.2.12 -> log 0.4.35 default")
rust = ["rustc", "+1.95.0"]
version = subprocess.check_output(rust+["-vV"], text=True)
assert "host: x86_64-unknown-linux-gnu" in version and "release: 1.95.0" in version
assert version.splitlines()[0].replace("rustc ", "rustc version ").encode() in binary
print(version.splitlines()[0])
with tempfile.TemporaryDirectory(dir="work") as tmp:
    path = Path(tmp)/"log.o"
    for alloc in (True, False):
        subprocess.run(rust+["--edition=2021", "--crate-name", "log", "--crate-type=lib",
                             "-O", "--emit=obj", "-o", path, vendor/"src/lib.rs"] +
                       (["--cfg", 'feature="alloc"'] if alloc else []), check=True)
        obj = ELFFile(io.BytesIO(path.read_bytes()))
        syms = {s.name: s for s in obj.get_section_by_name(".symtab").iter_symbols()}
        boxed = any("log16set_boxed_logger" in n for n in syms)
        assert boxed == alloc
        print("alloc", alloc, "set_boxed_logger", boxed)


def object_part(key):
    sym, = [s for n, s in syms.items() if key in n]
    sec = obj.get_section(sym["st_shndx"])
    assert sym["st_value"] == 0 and sym["st_size"] == sec["sh_size"]
    rel = obj.get_section_by_name(".rela"+sec.name)
    tab = obj.get_section(rel["sh_link"])
    return sec.data(), [(r["r_offset"], r["r_info_type"], r["r_addend"],
                         tab.get_symbol(r["r_info_sym"])) for r in rel.iter_relocations()]


raw, fields = object_part("log..Level$u20$as$u20$core..fmt..Display")
alt, other = object_part("log..LevelFilter$u20$as$u20$core..fmt..Display")
assert raw == alt and [(p,t,a,s.name) for p,t,a,s in fields] == [
    (p,t,a,s.name) for p,t,a,s in other]
table, pointers = object_part("log15LOG_LEVEL_NAMES")
assert len(table) == 96 and len(pointers) == 6
names = []
for i, (off, kind, add, sym) in enumerate(pointers):
    assert off == 16*i and kind == 1
    start = sym["st_value"]+add
    size = struct.unpack_from("<Q", table, off+8)[0]
    names.append(obj.get_section(sym["st_shndx"]).data()[start:start+size])
    print("R_X86_64_64", off, "addend", add, names[-1].decode())
print("Display raw", raw.hex(), sha(raw))
print("LOG_LEVEL_NAMES raw", table.hex())
target = fde(fmt, 35)
peer = fde(caller, 2543)
rows = {r["start"]: r for r in json.loads(Path("research/catalogue/byte-coverage.json").read_bytes())["windows"]
        if r["start"] in (fmt, caller, 0x47359e0)}
assert "set_boxed_logger" in rows[0x47359e0]["label"]
setter = fde(0x47359e0, 233)
assert sha(setter) == rows[0x47359e0]["target_body_sha256"]
print("registered set_boxed_logger", sha(setter))
for va, body, packet in [(fmt, target, "vendor-census"), (caller, peer, "rust-tls-runtime-census")]:
    d = work/("RE-002-node115-"+packet)
    rec = next(r for r in json.loads((d/"census.json").read_bytes())["records"] if r["start"] == va)
    source = (d/"bodies.bin").read_bytes()[rec["source_offset"]:][:len(body)]
    assert sha(source) == rec["source_body_sha256"]
    assert sha(body) == rec["target_body_sha256"] == rows[va]["target_body_sha256"]
    diffs = [i for i,(x,y) in enumerate(zip(source,body)) if x != y]
    mask = {r["offset"]+i for r in rec["relocations"] for i in range(r["width"])}
    if va == caller:
        assert any(r["offset"] == 1064 and r.get("relaxation") == "gottpoff-ie-le" for r in rec["relocations"])
        assert source[1061:1068].hex() == "488b0500000000" and body[1061:1068].hex() == "48c7c0d8fbffff"
        assert set(diffs) - mask == {1062, 1063}
        mask.update((1062, 1063))
    assert set(diffs) <= mask and len(body)-len(diffs) == rows[va]["raw_equal_bytes"]
    print(hex(va), "source", sha(source), "target", sha(body), "diff count", len(diffs))
    if va == fmt:
        assert raw == source
        print("formatter offsets", diffs)
    else:
        assert "FormattedChunk6encode" in rec["symbol"]
        assert dict(offset=941, kind=9, width=4, addend=-4) in rec["relocations"]
        print("caller diff offsets sha256(u16le)", sha(struct.pack("<%dH"%len(diffs), *diffs)))

# Locate the data independently of the instruction displacements.
relative = {va: add for va, info, add in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}
relro = elf.get_section_by_name(".data.rel.ro")
base = relro["sh_addr"]
data = relro.data()


def find_table(rel):
    hits = []
    pos = data.find(table)
    while pos >= 0:
        addr = base+pos
        if all(addr+16*i in rel and region(".rodata", rel[addr+16*i], len(name)) == name
               for i, name in enumerate(names)):
            hits.append(addr)
        pos = data.find(table, pos+1)
    return hits


level_table, = find_table(relative)
print("relro", hex(level_table), "string VAs", *(hex(relative[level_table+16*i]) for i in range(6)))
lib = work/"RE-002-node115-std-table-link"
pad, = [r for r in json.loads((lib/"linked-comparison.json").read_bytes())["records"]
        if r["source_symbol"] == fields[1][3].name]
assert "Formatter3pad" in pad["source_symbol"]
helper = int(pad["id"].split("-")[-1], 16)
pad_code = fde(helper, pad["length"])
assert sha(pad_code) == pad["sha256"]
assert (lib/"linked-code.bin").read_bytes()[pad["offset"]:][:len(pad_code)] == pad_code
print("Formatter::pad", sha(pad_code))
got = elf.get_section_by_name(".got")


def slot(dest):
    hit, = [va for va, add in relative.items()
            if add == dest and 0 <= va-got["sh_addr"] < got["sh_size"]]
    return hit


def displacement(start, offset, addend, dest):
    return struct.pack("<i", slot(dest)+addend-(start+offset))


assert "log15LOG_LEVEL_NAMES" in fields[0][3].name
assert [(p,t,a) for p,t,a,s in fields] == [(13,9,-4), (31,9,-4)]
parts = []
cursor = 0
for (p,t,a,s), dest in zip(fields, [level_table, helper]):
    assert raw[p:p+4] == bytes(4)
    parts.extend([raw[cursor:p], displacement(fmt, p, a, dest)])
    cursor = p+4
    print("R_X86_64_GOTPCREL", p, a, hex(slot(dest)), "->", hex(dest))
linked = b"".join(parts)+raw[cursor:]
assert linked == target
print("Display linked", linked.hex(), "35/35")

# Follow the variant dispatch, argument construction and shared write site.
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True


def decode(va, code):
    ins = list(md.disasm(code, va))
    assert sum(x.size for x in ins) == len(code)
    return {x.address: x for x in ins}


def rip(ins):
    return ins.address+ins.size+ins.disp


ins = decode(caller, peer)
assert ins[caller+17].op_str == "r12, rcx"
jt = rip(ins[caller+73])
assert peer[80:89].hex() == "486304814801c8ffe0"
case = jt+struct.unpack("<i", region(".rodata", jt+4, 4))[0]
assert case == caller+918
load = ins[case+20]
assert load.mnemonic == "mov" and load.op_str.startswith("rax, qword ptr [rip + ")
assert load.address+load.disp_offset == caller+941
branch = ins[case+27]
join = branch.operands[0].imm
assert branch.mnemonic == "jmp" and join == caller+985
assert peer[918:938] == source[918:938] and peer[985:990] == source[985:990]
assert ins[case].op_str == "rax, qword ptr [r12 + 0x30]"
assert ins[join].op_str == "qword ptr [rsp + 0x28], rax"
assert ins[join+20].op_str == "qword ptr [rbx + 0x48]"
assert peer[941:945] == displacement(caller, 941, -4, fmt)
assert relative[rip(load)] == fmt
print("case 1", hex(jt), "->", hex(case), "callback GOT", hex(rip(load)), "join", hex(join))
for i in ins.values():
    if case <= i.address <= branch.address or join <= i.address <= join+20:
        print(hex(i.address), i.mnemonic, i.op_str)
print("caller field", peer[941:945].hex(), "4/4")
bad = relative.copy()
bad[level_table+16] = bad[level_table+64]  # ERROR -> DEBUG, equal length
assert not find_table(bad)
wrong = bytearray(peer)
wrong[941] ^= 8
redirect = decode(load.address, bytes(wrong[938:945]))[load.address]
assert relative[rip(redirect)] != fmt
print("rejected ERROR->DEBUG and callback bit flip ->", hex(relative[rip(redirect)]))
