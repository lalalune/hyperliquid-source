"""MIT. RE-001 #3929. Offline sv1 spawn comparison, no target execution."""
import json
import runpy
import struct
from pathlib import Path

here = Path(__file__).resolve().parent
m = runpy.run_path(str(here.parent/"spawn-signal-exec/check.py"))
check, digest, run, target, pin, extents, builds, prior, spawn = (
    m[k] for k in "check digest run target pin extents builds prior spawn".split())
b = target.read_bytes()
check(digest(b) == pin, "node #115")
print(pin, run("rustc", "+1.95.0", "--version").strip())
root = here.parent.parent/"RE-002-node115-thinlto-std-vendor-census"
for name in ("Cargo.lock", "Cargo.toml", "src/main.rs"):
    print(name, digest((root/"sv1"/name).read_bytes()))
records = {x["start"]: x for x in json.loads((root/"census.json").read_text(encoding="utf-8"))["records"]}
rec = records[spawn]
objects = [Path("work/audit-sv1-"+d)/"x86_64-unknown-linux-gnu/release/deps"/rec["cgu"] for d in "ab"]
raw, fields = builds(objects, rec["symbol"])
check(digest(raw) == rec["source_body_sha256"] and len(raw) == 9849 and len(fields) == 235, "sv1")
rev = "49544a6dfe177df7be0ea829752b8b419f0ebd8e"
w = {x["start"]: x for x in json.loads(run("git", "show", rev+":research/byte-windows.json"))["windows"]}
row = w[spawn]
old = prior(row, len(raw))
p = row["relocations"]
residual = json.loads(Path(p["path"]).read_text(encoding="utf-8"))
for key in p["pointer"]:
    residual = residual[key]
pending = {x["offset"]: x for x in residual}
check(len(pending) == 84, "baseline")
rel = {s: v for s, k, v in struct.iter_unpack("<QQq", b[0x6be8:0x16a8b0]) if k == 8}


def slot(t):
    s, = [s for s in rel if 0x64df458 <= s < 0x64ee158 and rel[s] == t]
    return s


def native(t):
    data = b[t-4096:w[t]["end"]-4096]
    check(digest(data) == w[t]["target_body_sha256"], "target hash")
    return data


# Use peer symbol identities, independent of the tested call displacements.
peers = [0x5c9a710, 0x5c97230, 0x5c701b0, 0x5c990f0, 0x5c8b9f0, 0x5c7f850,
         0x5c87f70, 0x5c75080, 0x5c87510, 0x5c74b90, 0x5ca19c0, 0x5c94a80,
         0x5c8e150, 0x5c700a0, 0x5ca5610, 0x5c7550f, 0x5c84880, 0x5c870c0,
         0x5c874d0, 0x5cad560, 0x5c9b050, 0x5c743f0, 0x5c74240, 0x5c75030,
         0x5c744a0, 0x5c75360, 0x5c74140]
handler = 0x5ca3900
extents({t: w[t] for t in [spawn, handler, *peers]})
names = {}
for t in peers:
    native(t)
    name = records[t]["symbol"] if t in records else w[t]["label"].split()[-1]
    if t == 0x5c9b050:
        check(w[t]["label"] == "std::process::abort", "abort")
        name = "_RNvNtCsjrHSEGnQ3l9_3std7process5abort"
    names[name.split(".llvm")[0]] = t
drop = runpy.run_path(str(here.parent/"spawn-write-result/check.py"))
names[drop["symbol"]] = drop["drop"]

# Predict BSS addresses from two startup flag stores and object layout.
flags = set()
for va in (0x5c99b4b, 0x5c99bc0):
    store = b[va-4096:va-4096+7]
    check(store[:2] == b"\xc6\x05" and store[6] == 1, "startup store")
    flags.add(va+7+struct.unpack_from("<i", store, 2)[0])
    print(hex(va), store.hex())
flag, = flags
sections = {}
obj = objects[0].read_bytes()
for line in run("readelf", "-WS", objects[0]).splitlines():
    if "] ." in line:
        parts = line.split("] ")[1].split()
        sections[parts[0]] = (int(parts[3], 16), int(parts[4], 16), int(parts[-1]))
data = {}
cursor = None
for name, (_, size, align) in sections.items():
    if not name.startswith(".bss."):
        continue
    if "8ENV_LOCK" in name:
        cursor = flag - size
    if cursor is None:
        continue
    cursor = (cursor+align-1) // align * align
    print("layout", hex(cursor), size, align, name)
    data[name] = cursor
    if "8ENV_LOCK" in name:
        data[name[5:]] = cursor
    if name.endswith("GLOBAL_PANIC_COUNT"):
        data[name[5:]] = slot(cursor)
        break
    cursor += size


def section(key):
    off, size, _ = sections[key]
    return obj[off:off+size]


anon = ".Lanon.eb89d4395b0ead844ef0b45b8b54da85."
literal = ".rodata."+anon+"37"
prefix = ".data.rel.ro."+anon
handler_raw, refs = builds(objects, records[handler]["symbol"])
check(digest(handler_raw) == records[handler]["source_body_sha256"], "handler source")
for i, name in [(0x4db, literal), (0x4e2, prefix+"38")]:
    check((i, "R_X86_64_PC32", name, -4) in refs, "shared symbol")
    site = native(handler)[i-3:i+4]
    check(site[:3] == handler_raw[i-3:i], "lea")
    data[name] = handler+i+4+struct.unpack_from("<i", site, 3)[0]
    print("handler", hex(handler+i), site.hex(), name, hex(data[name]))
text = section(literal)
check(b[data[literal]:data[literal]+len(text)] == text, "assertion text")
print("assertion", text.hex(), b.count(text))
constant = section(".rodata.cst4")[8:12]
symbol, = [l for l in run("readelf", "-Ws", objects[0]).splitlines() if l.endswith(" "+anon+"202")]
check(symbol.split()[1:3] == ["0000000000000008", "4"] and b[0x430400:0xb9ea40].count(constant) == 1, "unique NOEX")
data[anon+"202"] = b.index(constant, 0x430400, 0xb9ea40)
print(symbol, constant.hex())

# Match compiler Location descriptors including their pointed-to file strings.
rela = run("readelf", "-Wr", objects[0])
order = [k for k in sections if k.startswith(".data.rel.ro.")]
check(order[order.index(prefix+"123")-1] == prefix+"107", "adjacent descriptors")
for suffix in ("38", "107", "123"):
    name = prefix+suffix
    descriptor = section(name)
    entry = rela.split("Relocation section '.rela"+name+"'")[1].splitlines()[2].split()
    check(entry[2:3] == ["R_X86_64_64"] and entry[4:6] == [".rodata.str1.1", "+"]
          and int(entry[0], 16) == 0 and len(descriptor) == 24, "file pointer")
    n = struct.unpack_from("<Q", descriptor, 8)[0]
    off = int(entry[-1], 16)
    path = section(entry[4])[off:off+n]
    hits = [s for s, v in rel.items() if b[v:v+n] == path and b[s-8192+8:s-8192+24] == descriptor[8:]]
    print(name, descriptor.hex(), path.decode(), list(map(hex, hits)))
    if suffix == "107":
        anchor, = hits
        data[prefix+"123"] = anchor+24
    else:
        check(data[name] in hits, "predicted location")

long_refs = {}
for line in run("objdump", "-r", "-j", ".text."+rec["symbol"], objects[0]).splitlines():
    if "remove_leaf_kv" in line:
        addr, kind, expr = line.split()
        long_refs[int(addr, 16)] = expr.split("-0x")[0]
out = bytearray(raw)
print("compiler", raw.hex())
used = set()
for off, kind, name, add in fields:
    check(raw[off:off+4] == bytes(4), "compiler field")
    if off not in pending:
        # Retain previously placed fields only from the pinned compiled candidate.
        out[off:off+4] = old[off:off+4]
        continue
    f = pending.pop(off)
    check(f["addend"] == add and f["width"] == 4 and
          kind == "R_X86_64_"+{2:"PC32", 4:"PLT32", 9:"GOTPCREL"}[f["kind"]], "RELA")
    if name in data:
        dest = data[name]
    else:
        key = name.removeprefix(".text.").split(".llvm")[0]
        if len(name) == 256:
            check(long_refs[off].startswith(name), "readelf prefix")
            name = long_refs[off]
            key = name.removeprefix(".text.")
        t = names[key]
        used.add(t)
        dest = slot(t) if kind.endswith("GOTPCREL") else t
    struct.pack_into("<i", out, off, dest+add-spawn-off)
    print(hex(spawn+off), kind, name, add, hex(dest), out[off:off+4].hex())
check(not pending and used == set(peers+[drop["drop"]]), "all residuals")
actual = native(spawn)
for tag, candidate in [("raw", raw), ("prior", old), ("linked", out)]:
    diff = [i for i, x in enumerate(candidate) if x != actual[i]]
    print(tag, len(candidate)-len(diff), digest(candidate), diff)
check(out == actual, "unmasked")
print("linked hex", out.hex())
for off, *_ in fields:
    bad = out.copy()
    struct.pack_into("<i", bad, off, struct.unpack_from("<i", bad, off)[0]+1)
    check(bad != actual, "shifted operand")
check(out[:-1] != actual and bytes([out[0]^1])+out[1:] != actual, "extent and opcode")
print("rejected 235 independent shifts, truncation and opcode inversion")
other = next(s for s in hits if s != data[prefix+"123"])
off, = [i for i, _, n, _ in fields if n == prefix+"123"]
wrong = out.copy()
struct.pack_into("<i", wrong, off, other-spawn-off-4)
check(wrong != actual, "same content, different descriptor")
print("rejected duplicate descriptor", hex(other), hex(off))
