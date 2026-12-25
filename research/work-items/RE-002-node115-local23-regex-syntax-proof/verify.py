"""RE-002 #3929. Run from repository root, offline, with rustc +1.95.0."""
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def reject(fn, reason):
    try:
        fn()
    except ValueError as err:
        check(str(err) == reason, "wrong control failure")
        print("rejected", reason)
        return
    raise ValueError("control survived")


def digest(data):
    return hashlib.sha256(data).hexdigest()


vendor = Path("src/node115-db/vendor")
syntax = vendor / "regex-syntax-0.8.12"
sys = vendor / "librocksdb-sys-0.11.0+8.1.1"
bindgen = vendor / "bindgen-0.65.1"
target = Path("artifacts/node/115/hl-node")
data = target.read_bytes()
sha = digest(data)
check(sha == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", sha)
check(b"regex-syntax-" not in data, "path lead")
rows = re.findall(rb"^    (\d+),", (syntax / "src/rank.rs").read_bytes(), re.M)
rank = bytes(map(int, rows))
check(len(rank) == 256 and rank not in data, "rank lead")
print("ELF literal regex-syntax- absent, contiguous rank[256] absent", digest(rank))

build = (sys / "build.rs").read_text()
check('version = "0.8.12"' in (syntax / "Cargo.toml").read_text(), "vendor")
check("regex-syntax" not in Path("src/node115-db/Cargo.lock").read_text(), "db lock")
check(build.index('fs::copy(') < build.index('return;') < build.index('bindgen::Builder'),
      "binding copy path")
check("RxSet::new(items)" in (bindgen / "regex_set.rs").read_text(), "set")
check(".build_many(&patterns)" in
      (vendor / "regex-1.13.2/src/builders.rs").read_text(), "builder")
meta = (vendor / "regex-automata-0.4.19/src/meta/regex.rs").read_text()
check("use regex_syntax::" in meta and ".parse(p.as_ref())" in meta
      and ".translate(p.as_ref(), ast)" in meta, "translation")
item, = re.findall(r'\.blocklist_type\("([^"]+)"\)', build)
check('format!("^({})$", item)' in (bindgen / "regex_set.rs").read_text(), "anchors")
check("blocklisted_types.matches(&name)" in (bindgen / "ir/item.rs").read_text(), "matcher")
bindings = (sys / "bindings-x86_64-unknown-linux-gnu.rs").read_text()
handle = "rocksdb_writebatch_t"
check("pub struct rocksdb_writebatch_t {" in bindings and
      "pub fn rocksdb_writebatch_count(arg1: *mut rocksdb_writebatch_t) -> libc::c_int;"
      in bindings, "declaration")
check("ffi::rocksdb_writebatch_count(self.inner) as usize" in
      (vendor / "rocksdb-0.21.0/src/write_batch.rs").read_text(), "len")
cpp = (sys / "rocksdb/db/write_batch.cc").read_text()
for expression in ("DecodeFixed32(b->rep_.data() + 8)", "EncodeFixed32(&b->rep_[8], n)",
                   "DecodeFixed64(b->rep_.data())", "EncodeFixed64(&b->rep_[0], seq)"):
    check(expression in cpp, expression)
check("return b->rep.Count();" in (sys / "rocksdb/db/c.cc").read_text(), "C bridge")

with tempfile.TemporaryDirectory(dir="work") as tmp:
    lib = Path(tmp) / "libregex_syntax.rlib"
    exe = Path(tmp) / "probe"
    rust = ["rustc", "+1.95.0", "--edition=2021"]
    subprocess.run(rust + ["--crate-name", "regex_syntax", "--crate-type", "rlib",
                           "--cfg", 'feature="std"', syntax / "src/lib.rs", "-o", lib], check=True)
    subprocess.run(rust + ["--extern", f"regex_syntax={lib}", Path(__file__).with_name("probe.rs"),
                           "-o", exe], check=True)

    def check_pattern(name):
        pattern = f"^({name})$"
        literal = subprocess.check_output([exe, pattern], text=True).strip()
        check(literal == name, "HIR literal")
        check(literal != handle, "blocklist selects batch type")
        print("syntax HIR Start Capture(1,Literal) End", pattern, "excludes", handle, "false")

    check_pattern(item)
    reject(lambda: check_pattern(handle), "blocklist selects batch type")

slot = 0x64e96b8
with target.open("rb") as stream:
    elf = ELFFile(stream)
    text = elf.get_section_by_name(".text")
    frame = elf.get_section_by_name(".eh_frame")
    rela = elf.get_section_by_name(".rela.dyn")
    entries = [(rela["sh_addr"] + i * 24, typ, addend)
               for i, (addr, typ, addend) in enumerate(struct.iter_unpack("<QQq", rela.data()))
               if addr == slot]
    (record, typ, entry), = entries
    check((typ, entry) == (8, 0x5d34a40), "relative relocation")
    print(f"RELA {record:#x} R_X86_64_RELATIVE {slot:#x} -> {entry:#x}")
    code = text.data()
    base = text["sh_addr"]
    frames = frame.data()
    fb = frame["sh_addr"]


def span(va, n):
    check(base <= va <= base + len(code) - n, "text bounds")
    return code[va-base:va-base+n]


def fde(addr, start, end):
    off = addr - fb
    size, back, delta, length = struct.unpack_from("<IIiI", frames, off)
    cie = off + 4 - back
    # Both observed v1 CIEs end augmentation data with R = pcrel|sdata4.
    header = frames[cie+4:cie+25]
    check(header.startswith(bytes.fromhex("00000000017a5200017810011b")) or
          (header.startswith(bytes.fromhex("00000000017a504c5200017810079b"))
           and header[20] == 0x1b), "CIE")
    check(size >= 12 and (addr+8+delta, length) == (start, end-start), "FDE")
    print(f"FDE {addr:#x} [{start:#x},{end:#x})")


windows = json.loads(Path("research/byte-windows/dep-native-libraries-02.json").read_text())["windows"]
linked = Path("research/work-items/RE-002-node115-rocksdb-snappy-text-tail/linked-code.bin")
reference = linked.read_bytes()
bodies = {}
for va, frame_va in [(entry, 0xfed948), (0x5fbb010, 0x1007be8), (0x5fbb000, 0x1007bd4),
                     (0x5fbbc30, 0x1007c68), (0x5fbbc40, 0x1007c7c), (0x5fbbc50, 0x1007c90)]:
    w, = [w for w in windows if w["id"] == f"node115-rocksdb-link-{va:x}"]
    src = w["source"]
    n = w["end"] - va
    check(w["start"] == va and src["length"] == n and src["path"] == str(linked), "window")
    fde(frame_va, va, va+n)
    actual = bodies[va] = span(va, n)
    other = reference[src["offset"]:src["offset"]+n]
    check(digest(actual) == w["target_body_sha256"] and digest(other) == src["body_sha256"], "hash")
    diffs = [i for i in range(n) if actual[i] != other[i]]
    check(not diffs, "native mismatch")
    print(actual.hex(), "target=source", digest(actual), "diffs", diffs)


def jump(va):
    body = bodies[va]
    check(len(body) == 9 and body[:5].hex() == "f30f1efae9", "tail")
    return va + 9 + struct.unpack_from("<i", body, 5)[0]


check(jump(entry) == 0x5fbb010 and jump(jump(entry)) == 0x5fbb000, "count chain")


def fields(getter):
    for body, access in [(getter, "8b4008"), (bodies[0x5fbbc30], "897008"),
                         (bodies[0x5fbbc40], "488b00"), (bodies[0x5fbbc50], "488930")]:
        check(body.hex() == "f30f1efa488b4740" + access + "c3", "header access")


fields(bodies[0x5fbb000])
bad = bytearray(bodies[0x5fbb000])
bad[10] = 4
reject(lambda: fields(bad), "header access")
print("unmasked native bytes", sum(map(len, bodies.values())), "batch+0x40 -> sequence:u64@0 count:u32@8")

sites = [base+i for m in re.finditer(rb"\xff\x15", code)
         if (i := m.start()) + 6 <= len(code)
         and base+i+6+struct.unpack_from("<i", code, i+2)[0] == slot]
check(sites == [0x3d4c3c0, 0x3d4c5fb, 0x3d4c73d], "slot sites")


def gate(raw, va, skip):
    check(raw[:5].hex() == "4889dfff15" and raw[9:12].hex() == "85c074", "eax zero gate")
    check(va+10+raw[12] == skip, "skip")


for va, (addr, start, end, skip, call) in zip(sites, [
        (0x125b644, 0x3d4c310, 0x3d4c43d, 0x3d4c3f8, 0x3d4c3da),
        (0x125b680, 0x3d4c440, 0x3d4c699, 0x3d4c630, 0x3d4c613),
        (0x125b6d4, 0x3d4c6a0, 0x3d4c7ba, 0x3d4c775, 0x3d4c757)]):
    fde(addr, start, end)
    check(start <= va-3 < call < skip < end, "caller bounds")
    raw = span(va-3, call+5-(va-3))
    gate(raw, va, skip)
    check(raw[13:-8].hex() in ("498b4638488b7040488d7c2408", "498b4738488b70404889e7")
          and raw[-8:-4].hex() == "4889dae8", "batch forwarding")
    dest = call+5+struct.unpack_from("<i", raw, len(raw)-4)[0]
    check(dest == 0x3d5eba0, "write helper")
    print(f"{va:#x} {raw.hex()} eax==0 -> {skip:#x} else {call:#x} -> {dest:#x} rdx=rbx")
bad = bytearray(raw)
bad[9] = 0x84
reject(lambda: gate(bad, va, skip), "eax zero gate")
