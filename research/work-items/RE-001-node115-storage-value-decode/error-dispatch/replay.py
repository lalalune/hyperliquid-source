"""Static #115 storage failure display. Execute only the local Rust probe."""
import contextlib
import io
import json
from pathlib import Path
import runpy
import struct
import subprocess
import tarfile
from elftools.elf.elffile import ELFFile

here = Path(__file__).resolve().parent
prior = here.parent / "string-utf8-identity"
log = io.StringIO()
with contextlib.redirect_stdout(log):
    previous = runpy.run_path(str(prior / "replay.py"))
if not (log.getvalue() == (prior / "comparison.txt").read_text()):
    raise AssertionError()
v = previous["v"]
sha, read, frames, slots = (v[k] for k in ("sha", "read", "frames", "slots"))
print("node115", sha(v["old"]["raw"]), "prior replay PASS")
root = Path("work/i3918/dispatch")
root.mkdir(exist_ok=True)
src = root / "dispatch.rs"
src.write_bytes((v["crate"] / "probes/dispatch.rs").read_bytes())
archive, = (Path.home()/".cargo/registry/cache").glob("*/rmp-0.8.14.crate")
if not (sha(archive.read_bytes()) == "228ed7c16fa39782c3b3468e974aec2795e9089153cd08ee2e9aefb3613334c4"):
    raise AssertionError()
with tarfile.open(archive) as t:
    marker = t.extractfile("rmp-0.8.14/src/marker.rs").read()
(root/"marker.rs").write_bytes(marker)
print("source", sha(src.read_bytes()), "rmp marker", sha(marker))
args = ["rustc", "+1.95.0", "--edition=2021", "-O", "-Crelocation-model=pie"]
subprocess.run([*args, "--emit=obj", src, "-o", root/"plain.o"], check=True)

def section(elf, name):
    sec = elf.get_section_by_name(name)
    if not (sec is not None):
        raise AssertionError()
    return sec

def refs(elf, sec):
    table = section(elf, ".symtab")
    for r in section(elf, ".rela"+sec.name).iter_relocations():
        yield r, table.get_symbol(r["r_info_sym"])

def display(elf):
    sec, = [s for s in elf.iter_sections() if s.name.startswith(".text.")
            and "dispatch..Failure" in s.name and "Display" in s.name]
    return sec

plain = ELFFile(io.BytesIO((root/"plain.o").read_bytes()))
print("plain", len(display(plain).data()), display(plain).data().hex())
if not (len(display(plain).data()) == 448):
    raise AssertionError()

def build():
    for path in root.glob("dispatch.*.rcgu.o"):
        path.unlink()
    subprocess.run([*args, "-Csave-temps", "-Clto=thin", "-Ccodegen-units=16",
                    "--out-dir", root, src], check=True)
    return {p.name:p.read_bytes() for p in sorted(root.glob("dispatch.dispatch.*.rcgu.o"))}

objects = build()
if not (objects and objects == build()):
    raise AssertionError()
print("two builds", len(objects), sha(b"".join(objects.values())))
elves = [ELFFile(io.BytesIO(data)) for data in objects.values()]
functions = {}
for elf in elves:
    for sym in section(elf, ".symtab").iter_symbols():
        if sym["st_info"]["type"] == "STT_FUNC" and sym["st_size"]:
            sec = elf.get_section(sym["st_shndx"])
            if sym["st_value"] == 0 and sym["st_size"] == len(sec.data()):
                functions[sym.name] = elf, sec
name, = [s for s in functions if "dispatch..Failure" in s and "Display" in s]
base = 0x5c3ee30
if not (slots[0x64e0a40] == base):
    raise AssertionError()
print("storage", hex(0x3d4821b), read(0x3d4821b,7).hex(), hex(base))
archive_record = json.loads((here.parents[1]/"RE-009-node115-stored-archive-errors/records.json").read_text())["records"][2]
if not (archive_record["start"] == base):
    raise AssertionError()
bindings = [r["destination"] for r in archive_record["references"]]
callbacks = {}
rows = dict(v["rows"])
for row in json.loads(Path("research/byte-windows/dep-rust-std.json").read_text())["windows"]:
    rows.setdefault(row["start"], row)

def check(va, raw, linked):
    target = read(va, frames[va]["end"]-va)
    print("FDE", hex(frames[va]["fde"]), hex(va), len(target), sha(target))
    print("target", target.hex())
    print("raw", raw.hex())
    print("linked", linked.hex())
    if not (linked == target):
        raise AssertionError()
    print("equal", sum(a == b for a,b in zip(raw,target)), len(linked))
    for i in range(len(target)):
        bad = bytearray(target)
        bad[i] ^= 1
        if not (bad != linked):
            raise AssertionError()
    print("byte controls", len(target))

def resolve(buf, r, va, addr):
    i = r["r_offset"]
    if not (buf[i:i+4] == bytes(4)):
        raise AssertionError()
    struct.pack_into("<i", buf, i, addr+r["r_addend"]-va-i)

def compare(fn, va, addresses):
    elf, sec = functions[fn]
    raw = sec.data()
    linked = bytearray(raw)
    print("function", fn)
    for (r,s), addr in zip(refs(elf,sec), addresses, strict=True):
        print(hex(r["r_offset"]), r["r_info_type"], s.name, hex(addr))
        if not (r["r_addend"] == -4):
            raise AssertionError()
        if r["r_info_type"] == 9:
            dest = slots[addr]
            row = rows[dest]
            if not (row["label"].split()[-1] == s.name):
                raise AssertionError()
            srcrow = row["source"]
            size = frames[dest]["end"]-dest
            with open(srcrow["path"], "rb") as f:
                f.seek(srcrow["offset"])
                code = f.read(size)
            print("slot", hex(dest), size, sha(code), code == read(dest,size))
            if not (sha(code) == srcrow["body_sha256"]):
                raise AssertionError()
            actual = read(dest,size)
            if not (sha(actual) == row["target_body_sha256"]):
                raise AssertionError()
            if code != actual:
                print("unresolved inner differences", [i for i in range(size) if code[i] != actual[i]])
                if not (dest == 0x5ca84b0):
                    raise AssertionError()
        else:
            if not (r["r_info_type"] == 2):
                raise AssertionError()
            if addr == 0x944260:
                table = elf.get_section(s["st_shndx"])
                data = bytearray(table.data())
                if not (len(data) == 36):
                    raise AssertionError()
                for j,(entry, label) in enumerate(refs(elf,table)):
                    if not (entry["r_info_type"] == 2 and entry["r_offset"] == j*4):
                        raise AssertionError()
                    if not (elf.get_section(label["st_shndx"]).name == sec.name):
                        raise AssertionError()
                    resolve(data,entry,addr,va)
                    print("tag", j, hex(va+entry["r_addend"]-4*j))
                if not (j == 8 and data == read(addr,36)):
                    raise AssertionError()
                print("table", data.hex())
            elif addr in frames:
                fn_name = s.name
                if not fn_name:
                    fn_name, = [n for n,(e,body) in functions.items()
                                if e is elf and body.name == elf.get_section(s["st_shndx"]).name]
                if not (fn_name in functions):
                    raise AssertionError()
                if not (callbacks.setdefault(addr,fn_name) == fn_name):
                    raise AssertionError()
            else:
                literal = elf.get_section(s["st_shndx"]).data()
                start = s["st_value"]
                literal = literal[start:start+s["st_size"]] if s["st_size"] else literal
                if not (literal and literal == read(addr,len(literal))):
                    raise AssertionError()
                print("literal", literal.hex())
        resolve(linked,r,va,addr)
    check(va,raw,linked)

compare(name,base,bindings)
for va, links in [(0x5c3ed30,[0x64df4b0]),(0x5c3ee10,[0x64df720]),
                  (0x5c3ed40,[a for _,a in previous["placements"]])]:
    compare(callbacks[va], va, links)
print("marker deferred", callbacks[0x5c3e4f0])

def prefix(addr):
    length = read(addr,1)[0]
    if not (read(addr+1+length,2) == b"\xc0\0"):
        raise AssertionError()
    return read(addr+1,length).decode()

out = subprocess.check_output([root/"dispatch"]).decode().splitlines()
print(*out, sep="\n")
if not (out == [
    prefix(0x431e54)+"unexpected end of file",
    prefix(0x434f0b)+"unexpected end of file",
    prefix(0x44dd05)+"Null", read(0x944323,31).decode(),
    prefix(0x4493ae)+"0", prefix(0x4493ae)+str(2**32-1),
    prefix(0x43e48f)+"sample", "direct",
    prefix(0x4426db)+"invalid utf-8 sequence of 1 bytes from index 0",
    prefix(0x4426db)+"incomplete utf-8 byte sequence from index 0",
    read(0x944342,20).decode()]):
    raise AssertionError()
