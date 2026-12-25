"""RE-002 #3929. Static only. Run from the repository root."""
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
from struct import unpack_from, iter_unpack, pack
from elftools.elf.elffile import ELFFile


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return sha256(data).hexdigest()


node = Path("artifacts/node/115/hl-node").read_bytes()
check(digest(node) == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("RE-002 #3929 node115", digest(node))
print("base ec24eb22a5a00d1adcfd3087caaeaef3f46f8582")
vendor = Path("src/node115-db/vendor")
lazy = vendor / "lazycell-1.3.0"
bind = vendor / "bindgen-0.65.1"
sys = vendor / "librocksdb-sys-0.11.0+8.1.1"
rocks = vendor / "rocksdb-0.21.0/src"


def ordered(path, *parts):
    text = " ".join(path.read_text(encoding="utf8").split())
    for part in parts:
        check(part in text, str(path) + " " + part)
        text = text.split(part, 1)[1]


ordered(lazy / "Cargo.toml", 'name = "lazycell"', 'version = "1.3.0"')
ordered(lazy / "src/lib.rs", "pub fn borrow_with<", "if let Some(value) = self.borrow()",
        "return value;", "let value = f();", "if self.fill(value).is_err()",
        "borrow_with: cell was filled by closure")
ordered(bind / "Cargo.toml", '[dependencies.lazycell] version = "1"')
ordered(bind / "ir/item.rs", "use lazycell::LazyCell;", "canonical_name: LazyCell<String>",
        "impl ItemCanonicalName for Item", "self.canonical_name .borrow_with(||", ".clone()")
ordered(bind / "codegen/mod.rs", "impl CodeGenerator for Function",
        "let mut canonical_name = item.canonical_name(ctx);", "result.seen_function(seen_symbol_name)")
ordered(sys / "Cargo.toml", "[build-dependencies.bindgen]")
ordered(sys / "build.rs", 'Ok("x86_64-unknown-linux-gnu")',
        'env::var_os("ROCKSDB_INCLUDE_DIR").is_none()', 'fs::copy(',
        '"bindings-x86_64-unknown-linux-gnu.rs"', 'return;', 'bindgen::Builder::default()')
ordered(sys / "rocksdb/include/rocksdb/c.h", "void rocksdb_env_destroy(rocksdb_env_t*);")
ordered(sys / "bindings-x86_64-unknown-linux-gnu.rs", 'extern "C" { pub fn rocksdb_env_destroy(arg1: *mut rocksdb_env_t);')
ordered(rocks / "env.rs", "Arc<EnvWrapper>", "inner: *mut ffi::rocksdb_env_t",
        "impl Drop for EnvWrapper", "ffi::rocksdb_env_destroy(self.inner)")
ordered(rocks / "db_options.rs", "ffi::rocksdb_cache_destroy(self.inner.as_ptr())",
        "struct OptionsMustOutliveDB", "env: Option<Env>", "row_cache: Option<Cache>")
ordered(sys / "rocksdb/db/c.cc", "struct rocksdb_env_t { Env* rep; bool is_default; };",
        "void rocksdb_env_destroy(rocksdb_env_t* env) { if (!env->is_default) delete env->rep; delete env; }")
print("vendor LazyCell<String> -> bindgen Function canonical_name / GNU copy bypass checked")
for marker in (b"lazycell", b"cell was filled by closure", b"bindgen-0.65.1"):
    print("literal", marker.decode(), node.count(marker))

elf = ELFFile(BytesIO(node))


def read(section, va, n):
    s = elf.get_section_by_name(section)
    off = va - s["sh_addr"]
    check(0 <= off <= s["sh_size"] - n, section)
    pos = s["sh_offset"] + off
    return node[pos:pos+n]


def fde(addr, size, lsda=False):
    raw = read(".eh_frame", addr, 21)
    length, back, rel, span, aug = unpack_from("<IIiIB", raw)
    cie = addr + 4 - back
    prefix = ("1c00000000000000017a504c5200017810079b" if lsda else
              "1400000000000000017a5200017810011b")
    check(read(".eh_frame", cie, len(prefix)//2).hex() == prefix, "CIE")
    check(length >= 13 + aug and span == size and aug == (4 if lsda else 0), "FDE")
    va = addr + 8 + rel
    if lsda:
        check(read(".eh_frame", cie + 23, 2) == b"\x1b\x1b", "pcrel sdata4")
        return va, addr + 17 + unpack_from("<i", raw, 17)[0]
    return va


got = {slot: target for slot, info, target in
       iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}


def slot(code, va, offset, opcode="ff15"):
    check(code[offset:offset+2].hex() == opcode, "indirect opcode")
    return va + offset + 6 + unpack_from("<i", code, offset+2)[0]


windows = json.loads(Path("research/byte-windows/dep-native-libraries-01.json").read_bytes())["windows"]


def native(name, addr, size):
    va = fde(addr, size)
    row, = [w for w in windows if w["start"] == va and w["end"] == va+size]
    check(row["label"].endswith(" rocksdb_" + name + "_destroy"), "label")
    src = row["source"]
    with Path(src["path"]).open("rb") as file:
        file.seek(src["offset"])
        ref = file.read(src["length"])
    body = read(".text", va, size)
    check(digest(ref) == src["body_sha256"] and digest(body) == row["target_body_sha256"], "hash")
    check(ref == body, "unmasked diff")
    print(name, hex(addr), hex(va), size, "source=target", digest(body), "diff=[]")
    return va, body


env, body = native("env", 0xfeda2c, 42)
cache, _ = native("cache", 0xfedab4, 49)
print("env raw", body.hex())
check(body[:37].hex() == "f30f1efa53807f08004889fb750e488b3f4885ff7406488b07ff50084889dfbe100000005b"
      and body[37] == 0xe9, "env guard, virtual delete and wrapper size")
plt = env + 42 + unpack_from("<i", body, 38)[0]
jump = slot(read(".plt", plt, 6), plt, 0, "ff25")
rel, = [r for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_offset"] == jump]
symbol = elf.get_section_by_name(".dynsym").get_symbol(rel["r_info_sym"]).name
check(rel["r_info_type"] == 7 and symbol == "_ZdlPvm", "sized delete")
print("wrapper tail", hex(plt), hex(jump), symbol)


def helper(entry, addr, dest):
    va = fde(addr, 46)
    code = read(".text", va, 46)
    check(got[entry] == va and code[:8].hex() == "53488b1f488b7b10", "payload")
    call = slot(code, va, 8)
    tail = slot(code, va, 38, "ff25")
    check(got[call] == dest, "destructor")
    check(code[14:38].hex() == "4883fbff7418f048ff4b087511be180000004889df31d25b"
          and code[44:].hex() == "5bc3" and got[tail] == 0x635de30, "weak release")
    print("FDE", hex(addr), "chain", *(hex(x) for x in (entry, va, call, dest, tail, got[tail])), code.hex())


helper(0x64e2128, 0xfdd934, env)
helper(0x64e2120, 0xfdd954, cache)


def caller(code, va, table):
    # Two observed layouts differ by the extra teardown before the first gate.
    shift = len(code) - 161
    check(table[:4].hex() == "ff9b1d01", "LSDA header")
    entries = iter(table[5:5+table[4]])

    def uleb():
        value = 0
        for i in range(10):
            byte = next(entries)
            value |= (byte & 127) << (7*i)
            if byte < 128:
                return value
        raise ValueError("ULEB")

    for off, pad, field, expected in [(26, 111, 16, 0x64e2128), (51, 106, 24, 0x64e2120)]:
        pos = off + shift
        check([uleb() for _ in range(4)] == [pos, 6, pad+shift, 0], "cleanup pad")
        base = "47" if shift == 0 and field == 16 else "43"
        gate = "488b" + base + f"{field:02x}4885c07410f048ff08750a488d7b{field:02x}"
        check(code[pos-19:pos].hex() == gate, "strong gate")
        check(slot(code, va, pos) == expected, "owner slot")
    check(code[106+shift:114+shift].hex() == "4989c6eb1c4989c6" and
          code[114+shift:133+shift] == code[32+shift:51+shift] and
          slot(code, va, 133+shift) == 0x64e2120, "cleanup cache")


for addr in (0x106a430, 0x10f48bc, 0x1178b00, 0x1194150, 0x12673dc,
             0x12acac8, 0x137a98c, 0x13a79e8, 0x13b8618, 0x125ce3c):
    size = 192 if addr == 0x125ce3c else 161
    va, ls = fde(addr, size, True)
    code = read(".text", va, size)
    table = read(".gcc_except_table", ls, 32)
    caller(code, va, table)
    pos = size - 135
    print("fde/start/env-call/pad/lsda", *(hex(x) for x in (addr, va, va+pos, va+pos+85, ls)),
          code[pos:pos+6].hex(), table[:15].hex())

print("extended caller gates", code[pos-19:pos+31].hex())
for kind in ("owner slot", "cleanup pad"):
    mutated, data = bytearray(code), bytearray(table)
    if kind == "owner slot":
        mutated[pos+2:pos+6] = pack("<i", 0x64e2120 - (va+pos+6))
    else:
        data[7] = data[12]  # redirect Env cleanup to the row-cache landing pad
    try:
        caller(mutated, va, data)
    except ValueError as error:
        check(str(error) == kind, "unexpected rejection")
        print("rejected", kind)
    else:
        raise ValueError("accepted corruption")
print("PASS 10 caller pairs, 2 helpers, 2 native comparisons, 2 controls")
