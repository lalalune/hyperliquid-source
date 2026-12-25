"""Offline RE-002 #3929. Run from the repository root with Capstone 5 and pyelftools."""
import hashlib
import json
import re
import struct
from io import BytesIO
from pathlib import Path

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from elftools.elf.elffile import ELFFile


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def contains(path, *items):
    source = " ".join(path.read_text(encoding="utf8").split())
    for item in items:
        check(item in source, item)


vendor = Path("src/node115-db/vendor")
clang = vendor / "clang-sys-1.9.1"
bind = vendor / "bindgen-0.65.1"
sys = vendor / "librocksdb-sys-0.11.0+8.1.1"
rocks = vendor / "rocksdb-0.21.0/src"
contains(clang / "Cargo.toml", 'name = "clang-sys" version = "1.9.1"')
contains(clang / "src/lib.rs", "fn clang_getArgType(type_: CXType, index: c_uint) -> CXType;",
         "fn clang_getNumArgTypes(type_: CXType) -> c_int;")
contains(bind / "clang.rs", "clang_getNumArgTypes(self.x)", "clang_getArgType(self.x, i as c_uint)")
contains(bind / "Cargo.toml", '[dependencies.clang-sys] version = "1"', 'runtime = ["clang-sys/runtime"]')
contains(sys / "Cargo.toml", '[build-dependencies.bindgen] version = "0.65" features = ["runtime"]')
contains(sys / "build.rs", 'Ok("x86_64-unknown-linux-gnu") && env::var_os("ROCKSDB_INCLUDE_DIR").is_none()',
         'fs::copy( "bindings-x86_64-unknown-linux-gnu.rs", out_path.join("bindings.rs"),',
         'return; } let bindings = bindgen::Builder::default()')
contains(sys / "rocksdb/include/rocksdb/c.h",
         "void rocksdb_write( rocksdb_t* db, const rocksdb_writeoptions_t* options, rocksdb_writebatch_t* batch, char** errptr);")
contains(sys / "bindings-x86_64-unknown-linux-gnu.rs",
         'extern "C" { pub fn rocksdb_write( db: *mut rocksdb_t, options: *const rocksdb_writeoptions_t, batch: *mut rocksdb_writebatch_t, errptr: *mut *mut libc::c_char, );')
contains(rocks / "db.rs", "ffi_try!(ffi::rocksdb_write( self.inner.inner(), writeopts.inner, batch.inner ));",
         "self.write_opt(batch, &WriteOptions::default())")
contains(rocks / "ffi_util.rs", "let mut err: *mut ::libc::c_char = ::std::ptr::null_mut();",
         "let result = $($function)::*($($arg,)* &mut err); if !err.is_null()")
contains(sys / "rocksdb/db/c.cc", "SaveError(errptr, db->rep->Write(options->rep, &batch->rep));",
         "struct rocksdb_t { DB* rep; };", "struct rocksdb_writeoptions_t { WriteOptions rep; };",
         "struct rocksdb_writebatch_t { WriteBatch rep; };")
contains(sys / "rocksdb/include/rocksdb/utilities/stackable_db.h",
         "Status Write(const WriteOptions& opts, WriteBatch* updates) override { return db_->Write(opts, updates); }")
print("vendor clang-sys 1.9.1 -> bindgen 0.65.1 build route | GNU default copies binding | rocksdb_write(DB*,const options*,batch*,char**)")

data = Path("artifacts/node/115/hl-node").read_bytes()
digest = sha(data)
check(digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", "node")
print("node115", digest)
elf = ELFFile(BytesIO(data))
check(elf["e_machine"] == "EM_X86_64", "machine")
rel = {addr: value for addr, info, value in struct.iter_unpack(
    "<QQq", elf.get_section_by_name(".rela.dyn").data()) if info == 8}


def read(addr, size):
    off, = elf.address_offsets(addr, size)
    return data[off:off + size]


prior = Path("research/work-items/RE-009-i3910-rocksdb-crate-census")
a = 0x2a0e680
row, = [r for r in json.loads((prior / "census.json").read_text())["records"] if r["start"] == a]
pos = row["source_offset"]
source = (prior / "bodies.bin").read_bytes()[pos:pos+370]
target = read(a, 370)
check(sha(source) == row["source_body_sha256"] == "70ac5d189a97ea054e3b62ec97cfb5f62f4af51163e47211ad3eaf8f5d848571", "source")
check(sha(target) == row["target_body_sha256"] == "8ff760444b9a3b651148e64eefb670f11971cd02cd975e382f996600b1ed85eb", "caller")
diff = {i for i, (x, y) in enumerate(zip(source, target)) if x != y}
fields = {i for r in row["relocations"] for i in range(r["offset"], r["offset"] + r["width"])}
check(diff == fields and len(diff) == 72, "caller differences")
check(any(b["offset"] == 68 and b["symbol"] == "rocksdb_write" for b in row["bindings"]), "call symbol")
print("DBCommon::write 298/370 raw equal, differences exactly 18 x 4 relocation bytes")
print("source", sha(source))
print("target", sha(target))

cs = Cs(CS_ARCH_X86, CS_MODE_64)
cs.detail = True


def decode(addr, body):
    return {i.address: i for i in cs.disasm(body, addr)}


def expect(ins, pc, *ops):
    for op in ops:
        i = ins[pc]
        text = i.mnemonic + " " + i.op_str
        check(text == op, hex(pc))
        pc += i.size
    return pc


def rip(i):
    return i.address + i.size + i.disp


caller = decode(a, target)
expect(caller, a+14, "mov r13, rdx", "mov r12, rsi", "mov r15, rdi")
check(caller[a+23].mnemonic == "call" and rel[rip(caller[a+23])] == 0x5d34d60, "options")
expect(caller, a+29, "test rax, rax", "je 0x2a0e79c", "mov r14, rax",
       "mov rdi, qword ptr [r12 + 0x30]", "mov qword ptr [rsp + 8], 0",
       "lea rcx, [rsp + 8]", "mov rsi, rax", "mov rdx, r13")
edge = caller[a+66]
slot = rip(edge)
w = rel[slot]
check(edge.mnemonic == "call" and edge.disp_offset == 2 and slot == 0x64e6f78 and w == 0x5d34410, "write")
expect(caller, a+72, "mov r12, qword ptr [rsp + 8]", "test r12, r12", "je 0x2a0e720")
print(f"{edge.address:#x} -> GOT {slot:#x} -> {w:#x} | rcx=&null_slot[rsp+8] reload 0x2a0e6c8")

table = 0x64c82c0
name = b"N7rocksdb11StackableDBE\0"
check(read(rel[rel[table-8]+8], len(name)) == name, "RTTI")
forward = rel[table+0xe0]
check(forward == 0x5d2d3e0, "slot 28")
f = decode(forward, read(forward, 71))
expect(f, forward+12, "mov rsi, qword ptr [rsi + 8]")
expect(f, forward+32, "mov rax, qword ptr [rsi]", "call qword ptr [rax + 0xe0]")
print(f"StackableDB RTTI -> {table:#x}+0xe0 -> {forward:#x} | +8 delegate call 0x5d2d403")


def dispatch(body):
    ins = decode(w, body)
    expect(ins, w+5, "mov r9, rsi", "push rbx", "mov rbx, rcx", "sub rsp, 0x28", "mov rsi, qword ptr [rdi]")
    pc = w+35
    shuffle = ("mov rbp, rsp", "mov rcx, rdx", "mov rdx, r9", "mov rdi, rbp")
    paths = []
    for depth in range(4):
        base, fn, other = ("rcx", "r8", "rax") if depth % 2 else ("rax", "rax", "r8")
        pc = expect(ins, pc, f"mov {base}, qword ptr [rsi]", f"mov {fn}, qword ptr [{base} + 0xe0]")
        if depth == 0:
            cmp = ins[pc]
            check(cmp.mnemonic == "cmp" and cmp.op_str.startswith("rax, qword ptr [rip + ")
                  and rip(cmp) == 0x64ed088 and rel[rip(cmp)] == forward, "guard")
            pc += cmp.size
        else:
            pc = expect(ins, pc, f"cmp {fn}, {other}")
        branch = ins[pc]
        check(branch.mnemonic == "jne", "guard branch")
        call = expect(ins, branch.operands[0].imm, *shuffle)
        expect(ins, call, "call " + fn, "jmp 0x5d344a4")
        paths.append(hex(call))
        pc = expect(ins, pc+branch.size, "mov rsi, qword ptr [rsi + 8]")
    call = expect(ins, pc, *shuffle, "mov rax, qword ptr [rsi]")
    check(expect(ins, call, "call qword ptr [rax + 0xe0]") == w+0x94, "join")
    expect(ins, w+0x94, "cmp byte ptr [rsp], 0", "je 0x5d344b5", "mov rsi, rbp",
           "mov rdi, rbx", "call 0x5d2e0e0")
    return paths + [hex(call)]


body = read(w, 265)
print("wrapper", sha(body))
print("guard GOT 0x64ed088 | depth 0..4 calls", *dispatch(body))
print("rdi=Status* rsi=receiver rdx=options rcx=batch | join 0x5d344a4 nonzero -> 0x5d2e0e0(errptr,Status*)")
bad = bytearray(body)
bad[0x5d34468-w+3] ^= 8
try:
    dispatch(bad)
except ValueError as err:
    check(str(err) == "0x5d34468", "wrong rejection")
    print("PASS corrupt third slot +0xe0 -> +0xe8 rejected at", err)
else:
    raise ValueError("accepted corrupted slot")
