"""Read-only node #115 ABI check. Only the native macro probe is run."""
import json
import re
import subprocess
import tempfile
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from struct import iter_unpack, unpack_from

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")

packet = Path(__file__).resolve().parent
vendor = Path("src/node115-db/vendor")
sysdir = vendor / "librocksdb-sys-0.11.0+8.1.1"
digest = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def source(path, *terms):
    data = path.read_text(encoding="utf8")
    for term in terms:
        assert " ".join(term.split()) in " ".join(data.split()), (path, term)
    return data


def macro_probe():
    source(vendor / "cexpr-0.6.0/Cargo.toml", 'name = "cexpr" version = "0.6.0"')
    source(vendor / "bindgen-0.65.1/Cargo.toml", "[dependencies.cexpr]")
    source(vendor / "bindgen-0.65.1/ir/var.rs", "parser.macro_definition(&cexpr_tokens)",
           "None => return Err(ParseError::Continue)")
    source(sysdir / "Cargo.toml", "[build-dependencies.bindgen]")
    build = source(sysdir / "build.rs", 'Ok("x86_64-unknown-linux-gnu") && env::var_os("ROCKSDB_INCLUDE_DIR").is_none()',
                   '.header(rocksdb_include_dir() + "/rocksdb/c.h")')
    assert build.index("fs::copy(") < build.index("return;", build.index("fs::copy(")) < build.index("bindgen::Builder")
    header = source(sysdir / "rocksdb/include/rocksdb/c.h",
                    "extern ROCKSDB_LIBRARY_API void rocksdb_write( rocksdb_t* db, const rocksdb_writeoptions_t* options, rocksdb_writebatch_t* batch, char** errptr);")
    name = re.search(r"#ifdef _WIN32.*?#endif\s*#else\s*#define ROCKSDB_LIBRARY_API\s*#endif\s*#else\s*#define (ROCKSDB_LIBRARY_API)[ \t]*\n#endif", header, re.S)[1]
    source(sysdir / "bindings-x86_64-unknown-linux-gnu.rs",
           "pub fn rocksdb_write( db: *mut rocksdb_t, options: *const rocksdb_writeoptions_t, batch: *mut rocksdb_writebatch_t, errptr: *mut *mut libc::c_char, );")
    source(vendor / "rocksdb-0.21.0/src/db.rs", "ffi_try!(ffi::rocksdb_write( self.inner.inner(), writeopts.inner, batch.inner ));")
    source(vendor / "rocksdb-0.21.0/src/ffi_util.rs", "let result = $($function)::*($($arg,)* &mut err);")
    source(sysdir / "rocksdb/db/c.cc", "SaveError(errptr, db->rep->Write(options->rep, &batch->rep));",
           "struct rocksdb_t { DB* rep;", "struct rocksdb_writebatch_t { WriteBatch rep;",
           "struct rocksdb_writeoptions_t { WriteOptions rep;")
    source(sysdir / "rocksdb/include/rocksdb/utilities/stackable_db.h",
           "class StackableDB : public DB", "return db_->Write(opts, updates);")
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        out = Path(tmp)
        def compile_unit(name, path, deps, features=(), edition="2018"):
            args = ["rustc", "+1.95.0", "--edition", edition, "--cap-lints=allow",
                    "-L", str(out), "--out-dir", str(out), "--crate-name", name]
            if name != "probe":
                args.append("--crate-type=rlib")
            for feat in features:
                args.extend(["--cfg", f'feature="{feat}"'])
            for dep in deps:
                args.extend(["--extern", f"{dep}={out}/lib{dep}.rlib"])
            subprocess.run([*args, str(path)], check=True)
        compile_unit("memchr", vendor/"memchr-2.8.4/src/lib.rs", [], ["std","alloc"], "2021")
        compile_unit("minimal_lexical", vendor/"minimal-lexical-0.2.1/src/lib.rs", [], ["std"])
        compile_unit("nom", vendor/"nom-7.1.3/src/lib.rs", ["memchr","minimal_lexical"], ["std","alloc"])
        compile_unit("cexpr", vendor/"cexpr-0.6.0/src/lib.rs", ["nom"])
        compile_unit("probe", packet/"macro.rs", ["cexpr"])
        print(subprocess.check_output([str(out/"probe"), name], text=True).strip())


macro_probe()
node = Path("artifacts/node/115/hl-node").read_bytes()
assert sha256(node).hexdigest() == digest
print("node115", digest)
elf = ELFFile(BytesIO(node))
assert elf["e_machine"] == "EM_X86_64" and elf.little_endian
text = elf.get_section_by_name(".text")
frame = elf.get_section_by_name(".eh_frame")
ro = elf.get_section_by_name(".rodata")
rela = {slot: value for slot, info, value in
        iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}


def read(section, va, size):
    offset = va - section["sh_addr"]
    assert 0 <= offset <= section["sh_size"] - size
    start = section["sh_offset"] + offset
    return node[start:start+size]


def body(fde, start, size):
    # These FDEs encode initial_location as pcrel sdata4.
    length, cie, delta, span = unpack_from("<IIiI", read(frame, fde, 16))
    assert length >= 12 and cie and fde + 8 + delta == start and span == size
    data = read(text, start, size)
    print(f"FDE {fde:#x} [{start:#x},{start+size:#x}) sha256={sha256(data).hexdigest()}")
    return data


rust = 0x2a0e680
caller = body(0x116998c, rust, 370)
registry = json.loads(Path("research/byte-windows.json").read_bytes())
row, = [w for w in registry["windows"] if w["start"] == rust]
src = row["source"]
placed = Path(src["path"]).read_bytes()[src["offset"]:][:src["length"]]
assert len(placed) == len(caller) == row["end"] - rust
assert sha256(placed).hexdigest() == src["body_sha256"]
assert sha256(caller).hexdigest() == row["target_body_sha256"]
record = json.loads(Path(row["evidence"]).read_bytes())["records"][82]
assert record["start"] == rust
assert any(r["offset"] == 68 and r["symbol"] == "rocksdb_write" for r in record["placed"])
diff = [i for i, (a,b) in enumerate(zip(caller, placed)) if a != b]
assert diff == [287,288,289,290,294,295,296,297]
assert [(r["offset"], r["width"]) for r in record["relocations"]] == [(287,4),(294,4)]
print(f'placed sha256={src["body_sha256"]} raw_equal=362/370 diff={diff}')

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def decode(data, va):
    return {i.address: i for i in cs.disasm(data, va)}


def sequence(code, pc, expected):
    for spec in expected.split("|"):
        ins = code[pc]
        actual = (ins.mnemonic + " " + ins.op_str).strip()
        assert actual == spec, (hex(pc), actual, spec)
        pc += ins.size
    return pc


def rip(ins):
    assert ins.reg_name(ins.operands[-1].mem.base) == "rip"
    return ins.address + ins.size + ins.operands[-1].mem.disp


c = decode(caller, rust)
site = sequence(c, 0x2a0e6a9, "mov rdi, qword ptr [r12 + 0x30]|mov qword ptr [rsp + 8], 0|lea rcx, [rsp + 8]|mov rsi, rax|mov rdx, r13")
assert site == rust + 68 - 2 and c[site].mnemonic == "call"
sequence(c, site+6, "mov r12, qword ptr [rsp + 8]|test r12, r12|je 0x2a0e720")
got = rip(c[site])
shim = rela[got]
assert got == 0x64e6f78 and shim == 0x5d34410
print(f"rocksdb_write {site:#x} -> RELATIVE[{got:#x}] -> {shim:#x}")
data = body(0x13d749c, shim, 265)
ap = 0x64c82c0
ti = rela[ap-8]
assert read(ro, rela[ti+8], 24) == b"N7rocksdb11StackableDBE\0"
assert read(ro, rela[rela[ti+16]+8], 14) == b"N7rocksdb2DBE\0"
forward = rela[ap+0xe0]
f = decode(body(0xfec08c, forward, 71), forward)
sequence(f, forward, "endbr64|push rbx|mov rbx, rdi|sub rsp, 0x10|mov rsi, qword ptr [rsi + 8]|mov rax, qword ptr fs:[0x28]|mov qword ptr [rsp + 8], rax|xor eax, eax|mov rax, qword ptr [rsi]|call qword ptr [rax + 0xe0]")
sequence(f, 0x5d2d41d, "mov rax, rbx|pop rbx|ret")
print(f"StackableDB RTTI={ti:#x} AP={ap:#x} slot28={forward:#x} this=[this+8]")


def check_paths(buf):
    code = decode(buf, shim)
    pc = sequence(code, shim, "endbr64|push rbp|mov r9, rsi|push rbx|mov rbx, rcx|sub rsp, 0x28|mov rsi, qword ptr [rdi]|mov rax, qword ptr fs:[0x28]|mov qword ptr [rsp + 0x18], rax|xor eax, eax")
    setup = "mov rbp, rsp|mov rcx, rdx|mov rdx, r9|mov rdi, rbp"
    paths = []
    for depth in range(4):
        table, fn, prev, dest = (("rax","rax","r8",0x5d344f8) if depth % 2 == 0
                                 else ("rcx","r8","rax",0x5d344e0))
        pc = sequence(code, pc, f"mov {table}, qword ptr [rsi]|mov {fn}, qword ptr [{table} + 0xe0]")
        if depth == 0:
            assert rip(code[pc]) == 0x64ed088 and rela[rip(code[pc])] == forward
            prev = "qword ptr [rip + 0x7b8c44]"
        branch = sequence(code, pc, f"cmp {fn}, {prev}")
        pc = sequence(code, branch, f"jne {dest:#x}|mov rsi, qword ptr [rsi + 8]")
        call = sequence(code, dest, setup)
        sequence(code, call, f"call {fn}|jmp 0x5d344a4")
        paths.append(f"depth={depth} jne@{branch:#x} -> {call:#x} {fn}")
    call = sequence(code, pc, setup + "|mov rax, qword ptr [rsi]")
    join = sequence(code, call, "call qword ptr [rax + 0xe0]")
    assert join == 0x5d344a4
    paths.append(f"depth=4 unguarded -> {call:#x} [rax+0xe0]")
    assert sequence(code, join, "cmp byte ptr [rsp], 0|je 0x5d344b5|mov rsi, rbp|mov rdi, rbx|call 0x5d2e0e0") == 0x5d344b5
    return paths


print(*check_paths(data), sep="\n")
print("join=0x5d344a4 status[0]!=0 -> 0x5d2e0e0(errptr,status)")
bad = bytearray(data)
bad[0x5d34489-shim] ^= 1
try:
    check_paths(bad)
except AssertionError as failure:
    assert failure.args[0] == ("0x5d34489", "je 0x5d344e0", "jne 0x5d344e0")
    print("control 0x5d34489 jne->je rejected at fourth guard")
else:
    raise AssertionError("accepted inverted fourth guard")
