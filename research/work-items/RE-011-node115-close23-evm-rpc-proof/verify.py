"""RE-011 #3922. Predict async callback fields without using callback operands."""
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

import capstone as cs
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, uleb

MODEL = HERE.with_name("RE-011-node115-evm-rpc-identity-batch-4")
SRC = ROOT / "src/evm-rpc/src"
CACHE = ROOT / "work/c23"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def rebuild():
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--lib", "--offline",
                    "--locked", "--manifest-path", MODEL / "Cargo.toml",
                    "--target-dir", CACHE, "-j2"], check=True)
    deps = CACHE / "release/deps"
    alloc, = deps.glob("libtikv_jemallocator-*.rlib")
    for src in [SRC / "registration.rs", SRC / "method_router.rs", MODEL / "harness.rs"]:
        (CACHE / src.name).write_bytes(src.read_bytes())
    subprocess.run(["rustc", "+1.95.0", "--edition=2021", "-O", "-C", "overflow-checks=yes",
                    "-C", "codegen-units=1", "--crate-name", "model", "-L", f"dependency={deps}",
                    "--extern", f"tikv_jemallocator={alloc}", "--extern",
                    f"support={CACHE}/release/libsupport.rlib", "-C", "lto=thin",
                    "-C", "save-temps", "harness.rs", "-o", "modelbin"], cwd=CACHE, check=True)
    obj, = CACHE.glob("modelbin.model*.rcgu.o")
    return ELFFile(io.BytesIO(obj.read_bytes()))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def read(section, va, size):
    sec = elf.get_section_by_name(section)
    delta = va - sec["sh_addr"]
    assert 0 <= delta <= sec["sh_size"] - size
    pos = sec["sh_offset"] + delta
    return data[pos:pos + size]


def code(va):
    body = read(".text", va, frames[va]["end"] - va)
    ins = list(md.disasm(body, va))
    assert ins[-1].address + ins[-1].size == frames[va]["end"]
    return ins


def rip(ins):
    assert ins.operands[-1].mem.base == cs.x86.X86_REG_RIP
    return ins.address + ins.size + ins.disp


def helpers():
    dyn = elf.get_section_by_name(".dynsym")
    got = elf.get_section_by_name(".got")
    result = {}
    for key, ident in [("_rjem_malloc", "node115-native-w3-tls-0315"),
                       ("handle_alloc_error", "node115-reserve-failure-141e251"),
                       ("panic_in_cleanup", "node115-std-1680cab")]:
        row, = [x for x in windows if x["id"] == ident]
        start = row["start"]
        assert row["component"] == "foundation" and key in row["label"]
        assert digest(read(".text", start, row["bytes"])) == row["target_body_sha256"]
        slot, = [a for a, v in pointers.items() if v == start and
                 0 <= a - got["sh_addr"] < got["sh_size"]]
        result[key] = slot
        print(key, ident, hex(start), "GOT", hex(slot), row["target_body_sha256"])
    result["memcpy"], = [a for a, info, add in dynrels if info & 0xffffffff == 6
                         and dyn.get_symbol(info >> 32).name == "memcpy" and add == 0]
    jump, = [r["r_offset"] for r in elf.get_section_by_name(".rela.plt").iter_relocations()
             if r["r_info_type"] == 7 and dyn.get_symbol(r["r_info_sym"]).name == "_Unwind_Resume"]
    plt = elf.get_section_by_name(".plt")
    result["_Unwind_Resume"], = [i.address for i in md.disasm(plt.data(), plt["sh_addr"])
                                 if i.mnemonic == "jmp" and i.bytes[:2] == b"\xff\x25" and rip(i) == jump]
    print("memcpy GLOB_DAT", hex(result["memcpy"]), "_Unwind_Resume JUMP_SLOT",
          hex(jump), "PLT", hex(result["_Unwind_Resume"]))
    return result


def rels(section):
    out = {}
    for r in obj.get_section_by_name(".rela" + section.name).iter_relocations():
        sym = symbols.get_symbol(r["r_info_sym"])
        idx = sym["st_shndx"]
        dest = obj.get_section(idx) if isinstance(idx, int) else None
        assert sym["st_value"] == 0
        out[r["r_offset"]] = (r["r_info_type"], r["r_addend"], sym.name or dest.name, dest)
    return out


def routes():
    # Walk both graphs from the builder, never selecting a model by target bytes.
    builder = code(0x2a05f60)
    loads = [j for j, i in enumerate(builder) if i.op_str.startswith("rdx, [rip")]
    source, = [s for s in obj.iter_sections() if s.name.startswith(".text._ZN5model12registration5build17")]
    edges = rels(source)
    assert len(loads) == 26
    for j in loads:
        load, call = builder[j], builder[j+4]
        assert load.mnemonic == "lea" and call.bytes[0] == 0xe8
        length, = [i.operands[1].imm for i in builder[j+1:j+4] if i.op_str.startswith("ecx,")]
        name = read(".rodata", rip(load), length)
        lit = edges[load.address + load.disp_offset - builder[0].address]
        assert lit[:2] == (2, -4) and lit[3].data() == name
        reg = call.operands[0].imm
        ins = code(reg)
        assert ins[28].op_str.startswith("qword ptr [rsp + 8],")
        if ins[28].operands[1].imm == 0:
            continue
        assert ins[28].operands[1].imm == 1
        desc = rip(ins[26])
        peer, va = pointers[desc+24], pointers[desc+40]
        assert va == pointers[desc+32] and frames[va]["end"] <= peer
        model_reg = edges[call.address + call.imm_offset - builder[0].address][3]
        tab, = [v[3] for v in rels(model_reg).values() if v[:2] == (2, -4)]
        slots = rels(tab)
        assert slots[40][:3] == slots[32][:3] and slots[40][:2] == (1, 0)
        cb = slots[40][3]
        # The consuming specialization also returns this concrete future.
        peer_obj = slots[24][3]
        assert frames[peer]["end"] - peer == peer_obj.data_size
        lea, = [i for i in code(peer) if i.mnemonic == "lea" and i.op_str.startswith("rdx, [rip")]
        link = rels(peer_obj)[lea.address + lea.disp_offset - peer]
        assert link[:2] == (2, -4)
        future = rip(lea)
        layout = read(".data.rel.ro", future+8, 16)
        assert layout == link[3].data()[8:24]
        drop, poll = pointers[future], pointers[future+24]
        assert drop in frames and poll in frames
        print(name.decode(), "reg/descriptor/peer/lea/callback/future/drop/poll",
              *(hex(a) for a in [reg, desc, peer, lea.address, va, future, drop, poll]))
        yield va, cb, link, future, drop


def predict(cb, va, link, future, drop):
    dests = dict(common)
    dests[link[2]] = future
    drop_link = rels(link[3])[0]
    assert drop_link[:2] == (1, 0)
    dests[drop_link[2]] = drop
    fields = {}
    for off, (kind, add, symbol, _) in rels(cb).items():
        key, = [k for k in dests if symbol == k or
                (k in ("panic_in_cleanup", "handle_alloc_error") and symbol.endswith(k))]
        expected = 2 if key == link[2] else 4 if key in ("_Unwind_Resume", drop_link[2]) else 9
        assert kind == expected and add == -4
        fields[off] = struct.pack("<i", dests[key] + add - (va + off))
        print(f"  +{off:x} R{kind} {symbol} {add} S={dests[key]:x} => {fields[off].hex()}")
    assert len(fields) == 7
    return fields


def compare(source, target, fields):
    pos = 0
    for off, value in sorted(fields.items()):
        if off < pos or source[pos:off] != target[pos:off] or target[off:off+4] != value:
            return False
        pos = off + 4
    return len(source) == len(target) and source[pos:] == target[pos:]


def unwind(va, lsda):
    # Omitted LPStart, indirect PC-relative type table, ULEB call entries.
    assert lsda[:4] == bytes.fromhex("ff9b1d01")
    length, pos = uleb(lsda, 4, len(lsda))
    end = pos + length
    rows = []
    while pos < end:
        row = []
        for _ in range(4):
            field, pos = uleb(lsda, pos, end)
            row.append(field)
        rows.append(tuple(row))
    assert pos == end and len(rows) == 4
    _, (start, size, cleanup, action), (second, span, panic, catch), _ = rows
    assert action == 0 and catch == 1
    ins = {i.address - va: i for i in code(va)}
    error, release, resume, abort = [ins[k] for k in (0x8a, 0x98, 0xa0, panic)]
    assert all(i.mnemonic == "call" for i in (error, release, resume, abort))
    assert start <= 0x8a and 0x8a + error.size == start + size
    assert ins[cleanup].op_str == "rbx, rax" and ins[second].op_str == "rdi, rsp"
    assert cleanup + ins[cleanup].size == second and second + ins[second].size == 0x98
    assert second + span == 0x98 + release.size and panic == 0xa5
    assert rip(error) == common["handle_alloc_error"] and rip(abort) == common["panic_in_cleanup"]
    assert resume.operands[0].imm == common["_Unwind_Resume"]
    return rows


def check():
    total = raw = controls = 0
    seen = set()
    for va, cb, link, future, drop in routes():
        assert va not in seen
        seen.add(va)
        fields = predict(cb, va, link, future, drop)
        source = cb.data()
        target = read(".text", va, frames[va]["end"] - va)
        assert compare(source, target, fields)
        row, = [x for x in windows if x["start"] == va and x["component"] == "evm-rpc"]
        diffs = [k for k, (a, b) in enumerate(zip(source, target)) if a != b]
        assert diffs == row["raw_difference_offsets"] and digest(target) == row["target_body_sha256"]
        total += len(target)
        raw += len(target) - len(diffs)
        print(" ", cb.name, source.hex())
        print("  raw_diff", *diffs)
        # Check the complete emitted exception section including action bytes.
        lsda = obj.get_section_by_name(cb.name.replace(".text.", ".gcc_except_table.")).data()
        addr = frames[va]["lsda"]
        assert len(lsda) == 36 and read(".gcc_except_table", addr, len(lsda)) == lsda
        print("  LSDA", hex(addr), lsda.hex(), unwind(va, lsda))
        for off in [0, *fields]:
            corrupt = bytearray(target)
            corrupt[off] ^= 1
            assert not compare(source, corrupt, fields)
            controls += 1
    assert (len(seen), total, raw, controls) == (15, 2565, 2161, 120)
    print("15 callbacks, 105 predicted fields, raw 2161/2565, placed 2565/2565,",
          "15 LSDA matches, 120 corruptions rejected")


if __name__ == "__main__":
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    assert digest(data) == SHA
    print(SHA, subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
          "capstone", cs.__version__)
    elf = ELFFile(io.BytesIO(data))
    frames = {f["start"]: f for f in eh_frame_records(data)[1]}
    dynrels = list(struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()))
    pointers = {a: val for a, typ, val in dynrels if typ == 8}
    md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
    md.detail = True
    windows = json.loads((ROOT / "research/catalogue/byte-coverage.json").read_bytes())["windows"]
    common = helpers()
    obj = rebuild()
    symbols = obj.get_section_by_name(".symtab")
    check()
