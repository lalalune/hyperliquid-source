"""RE-006 #3915. Static comparison, including unwind routes for both appends."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile

import capstone
import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import eh_frame_records, uleb

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CASES = [("high", 0x5919780, 0x5568a80, 0x170a, 0x5495680),
         ("low", 0x5919fc0, 0x5569000, 0xb9a, 0x5495210)]
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


def check(ok, detail):
    if not ok:
        raise ValueError(detail)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def setup(crate):
    # Same locked crate and temporary inlining hints as insert-counters.
    source = HERE.parent / "RE-006-i3915-insert-counters"
    for name in ("lib.rs", "fixtures.rs", "row.rs"):
        shutil.copyfile(HERE / name, crate / name)
    shutil.copyfile(source / "Cargo.lock", crate / "Cargo.lock")
    manifest = (source / "Cargo.toml").read_text()
    for name in ("indexmap-2.10.0", "hashbrown-0.15.4"):
        path = "../../../src/node115-risk-spot-hold-release/vendor/" + name
        folder = name.split("-")[0]
        shutil.copytree(source / path, crate / folder)
        manifest = manifest.replace(path, folder)
    (crate / "Cargo.toml").write_text(manifest)
    shutil.copyfile(ROOT / "src/node115-base/src/l1_map.rs", crate / "l1_map.rs")
    allocator = (HERE.parent / "RE-006-i3915-perp-rows/market.rs").read_text()
    (crate / "allocator.rs").write_text(allocator.split("#[repr(C)]", 1)[0])
    record = (HERE.parent / "RE-006-i3915-book-event-release/record.rs").read_text()
    (crate / "record.rs").write_text(record.replace("#[cfg(not(test))]\nextern crate base;\n", ""))

    def hint(path, signature, mode, previous=""):
        file = crate / path
        old = file.read_text()
        pattern = previous + "    " + signature
        check(old.count(pattern) == 1, signature)
        file.write_text(old.replace(pattern, f"    #[inline({mode})]\n    " + signature))

    hint("indexmap/src/map.rs", "pub fn entry(&mut self, key: K)", "always")
    hint("indexmap/src/map/core/entry.rs", "pub(crate) fn entry(&mut self, hash", "always")
    hint("indexmap/src/map.rs", "pub(crate) fn hash<Q:", "never")
    hint("hashbrown/src/raw/mod.rs", "pub fn find(&self, hash: u64, mut eq:", "never",
         "    #[inline]\n")
    hint("l1_map.rs", "pub fn get(&self, key: &K)", "always")


def object_frame(obj, idx):
    rel = obj.get_section_by_name(".rela.eh_frame")
    symbols = obj.get_section(rel["sh_link"])
    pc, = [r["r_offset"] for r in rel.iter_relocations() if r["r_info_type"] == 2
           and symbols.get_symbol(r["r_info_sym"])["st_shndx"] == idx and r["r_addend"] == 0]
    data = obj.get_section(rel["sh_info"]).data()
    size, back, initial, extent = struct.unpack_from("<IIII", data, pc-8)
    check(initial == 0 and extent == obj.get_section(idx).data_size, "object FDE")
    parent = pc-4-back
    width, = struct.unpack_from("<I", data, parent)
    return dict(cie=data[parent:parent+4+width].hex(), fde=data[pc-8:pc-4+size].hex())


def build():
    result = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        crate = Path(tmp) / "trial"
        crate.mkdir()
        setup(crate)
        flags = ["-j2", "--locked", "--offline", "--lib", "--target-dir", tmp]
        tests = subprocess.check_output(["cargo", "+1.95.0", "test", *flags], cwd=crate)
        check(b"test result: ok. 11 passed" in tests, "fixtures")
        subprocess.run(["cargo", "+1.95.0", "rustc", *flags, "--release", "--",
                        "-Csave-temps", "-Crelocation-model=pie"], cwd=crate, check=True,
                       env=dict(os.environ, RUSTFLAGS="-Cllvm-args=-inline-threshold=185"))
        for path in Path(tmp).glob("release/deps/book_counters-*.book_counters.*rcgu.o"):
            obj = ELFFile(io.BytesIO(path.read_bytes()))
            symbols = obj.get_section_by_name(".symtab")
            for name, *_ in CASES:
                sec = obj.get_section_by_name(".text." + name)
                if not sec:
                    continue
                sym, = symbols.get_symbol_by_name(name)
                idx = sym["st_shndx"]
                check(name not in result and sym["st_info"]["type"] == "STT_FUNC"
                      and sym["st_value"] == 0 and sym["st_size"] == sec.data_size
                      and obj.get_section(idx).name == sec.name, "object symbol")
                rel = obj.get_section_by_name(".rela" + sec.name)
                check(rel["sh_info"] == idx, "object RELA")
                rows = []
                for r in rel.iter_relocations():
                    s = symbols.get_symbol(r["r_info_sym"])
                    label = s.name or obj.get_section(s["st_shndx"]).name
                    rows.append([r["r_offset"], r["r_info_type"], r["r_addend"], label])
                table = obj.get_section_by_name(".gcc_except_table." + name)
                result[name] = (sec.data(), rows, object_frame(obj, idx), table.data())
                print(name, sec.data_size, len(rows), sha(sec.data()))
        check(len(result) == 2, "missing builds")
    return result


def disassemble(code, va):
    ins = {i.address-va: i for i in MD.disasm(code, va)}
    check(sum(i.size for i in ins.values()) == len(code), "incomplete decode")
    return ins


def routes(data, calls):
    check(data[:2] == b"\xff\x9b", "LSDA header")
    size, pos = uleb(data, 2, len(data))
    check(size+pos <= len(data) and data[pos] == 1, "type table or encoding")
    width, pos = uleb(data, pos+1, len(data))
    stop = pos+width
    check(stop <= len(data), "call site table size")
    rows = []
    while pos < stop:
        row = []
        for _ in range(4):
            value, pos = uleb(data, pos, stop)
            row.append(value)
        rows.append(row)
    for site, (length, pad, action) in calls.items():
        matches = [(d, a) for l, n, d, a in rows if l <= site and site+length <= l+n]
        check(matches == [(pad, action)], ("bad cleanup", hex(site), matches))
    return dict(raw=data.hex(), sites=rows)


def operands(code, va, flag, native):
    ins = disassemble(code, va)
    base, row, tmp = (0x1c0, 0x480, 0xe0) if native else (0x168, 0x420, 0x90)
    second = "r13" if native else "r15"
    marker = "rbp" if native else "r13"
    def stack(off):
        return f"[rsp + {base+off:#x}]"
    sites = {}

    def require(off, want):
        i = ins.get(off)
        got = None if i is None else i.mnemonic + " " + i.op_str
        check(got == want, (hex(off), want, got))
        sites[hex(off)] = got

    def pair(t, o, want):
        require(t if native else o, want)

    if native:
        require(0x332, "mov r14b, 1")
        require(0x377, "xor r14d, r14d")
        require(0x3ab, "cmp ebx, 2")
        require(0x3ee, "cmp ebx, 2")
        require(0x3f1, "cmove r13, rbp")
        require(0x6be, "mov r15, qword ptr [r14]")
        require(0x6d3, "mov r15, qword ptr [r14]")
        for off in (0x6d6, 0x725):
            require(off, "mov r12, qword ptr [r14 + 8]")
        for off in (0x6e1, 0x730):
            require(off, "add rdi, r12")
        require(0x822, "test r14b, r14b")
        require(0x825, f"je {va+0x82f:#x}")
    else:
        require(0x299, "mov r12b, 1")
        require(0x2da, "xor r12d, r12d")
        require(0x4e2, "xor r12d, r12d")
        for off in (0x5d8, 0x623):
            require(off, "add rdi, qword ptr [r14 + 8]")
        require(0x6c7, "test r12b, r12b")
        require(0x6ca, "jne 0x6d7")
    pair(0x11, 0x11, "mov qword ptr [rsp], r8")
    pair(0x279, 0x21b, "mov eax, dword ptr [r15 + 0x68]")
    pair(0x27d, 0x21f, "mov dword ptr [rsp + 0x38], eax")
    pair(0x281, 0x223, "mov rax, qword ptr [r15 + 0x60]")
    pair(0x285, 0x227, "mov qword ptr [rsp + 0x30], rax")
    idreg = "r13" if native else "r12"
    pair(0x28a, 0x22c, f"mov {idreg}, qword ptr [r15 + 0x38]")
    pair(0x29b, 0x23d, "cmovne rcx, rax")
    pair(0x29f, 0x241, "mov qword ptr [r15 + 0x38], rcx")
    pair(0x2ef, 0x274, f"lea rdi, [rsp + {row:#x}]")
    pair(0x2fd, 0x27f, f"mov rcx, {idreg}")
    pair(0x308, 0x288, f"mov qword ptr [rsp + 8], {idreg}")
    pair(0x312, 0x292, "add rsi, 0xe8")
    pair(0x366, 0x2c9, "mov edx, 0xd8")
    pair(0x385, 0x2e8, "mov rdx, qword ptr [rsp + 8]")
    pair(0x39a, 0x2f5, "cmp rbx, 3" if native else "cmp dword ptr [rsp + 0x90], 3")
    pair(0x39e, 0x2fd, f"je {va+(0x413 if native else 0x30c):#x}")
    pair(0x56b, 0x46c, "mov rcx, qword ptr [rax + 0x20]")
    pair(0x57d, 0x47e, "mov qword ptr [rax + 0x20], rcx")
    pair(0x58f, 0x490, f"mov qword ptr [r15 + {flag-0x132:#x}], rax")
    pair(0x5d4, 0x4d1, "mov qword ptr [rax], rdx")
    pair(0x5d7, 0x4d4, "cmp dword ptr [r15], 1")
    pair(0x5db, 0x4d8, f"jne {va+(0x609 if native else 0x500):#x}")
    pair(0x5dd, 0x4da, "mov rcx, qword ptr [r15 + 8]")
    pair(0x5e1, 0x4de, "mov rdx, qword ptr [r15 + 0x28]")
    pair(0x5e5, 0x4e5, f"movzx esi, byte ptr [r15 + {flag:#x}]")
    pair(0x5ed, 0x4ed, f"lea rdi, [rsp + {tmp:#x}]")
    pair(0x5f5, 0x4f5, "xor r8d, r8d")
    pair(0x607, 0x4fe, f"jmp {va+(0x626 if native else 0x513):#x}")
    pair(0x609, 0x500, "xorps xmm0, xmm0")
    for k, store, load, dest in [(0, (0x614, 0x50b), (0x62e, 0x56f), (0x646, 0x587)),
                                 (1, (0x60c, 0x503), (0x636, 0x577), (0x63e, 0x57f))]:
        loc = f"xmmword ptr [rsp + {tmp+16*k:#x}]"
        pair(*store, f"movaps {loc}, xmm0")
        pair(*load, f"movaps xmm{k}, {loc}")
        pair(*dest, f"movups xmmword ptr {stack(0x109+16*k)}, xmm{k}")
    pair(0x626, 0x51b, f"mov r14, qword ptr [rsp + {row+0xe0:#x}]")
    pair(0x64e, 0x523, f"lea rdi, {stack(8)}")
    pair(0x656, 0x52b, f"lea rsi, [rsp + {row:#x}]")
    pair(0x65e, 0x533, "mov edx, 0xa8")
    pair(0x669, 0x556, "mov rax, qword ptr [rsp]")
    pair(0x66d, 0x55a, "movups xmm0, xmmword ptr [rax]")
    pair(0x670, 0x55d, f"movups xmmword ptr {stack(0xf4)}, xmm0")
    pair(0x678, 0x565, "mov eax, dword ptr [rax + 0x10]")
    pair(0x67b, 0x568, f"mov dword ptr {stack(0x104)}, eax")
    pair(0x682, 0x53e, "mov eax, dword ptr [rsp + 0x38]")
    pair(0x686, 0x542, f"mov dword ptr {stack(0xf0)}, eax")
    pair(0x68d, 0x549, "mov rax, qword ptr [rsp + 0x30]")
    pair(0x692, 0x54e, f"mov qword ptr {stack(0xe8)}, rax")
    if native:
        for off in (0x5fd, 0x61c):
            require(off, "movabs rbp, 0x8000000000000000")
    else:
        require(0x58f, "movabs rax, 0x8000000000000000")
        require(0x599, "mov r13, rax")
    pair(0x69a, 0x59c, f"mov qword ptr {stack(0xb0)}, " + ("rbp" if native else "rax"))
    pair(0x6a2, 0x5a4, f"mov byte ptr {stack(0x108)}, 1")
    pair(0x6aa, 0x5ac, f"mov byte ptr {stack(0x129)}, 0")
    pair(0x6c1, 0x5c0, "mov rbx, qword ptr [r14 + 0x10]")
    for reg, tag, cmp, branch, start, mul, source, size in [
        ("rbx", (0x6b2,0x5b4), (0x6c5,0x5c4), (0x6c8,0x5c7), (0x6d6,0x5d1),
         (0x6da,0x5d1), (0x6e4,0x5dc), (0x6ec,0x5e4)),
        (second, (0x70b,0x603), (0x717,0x60f), (0x71a,0x612), (0x729,0x61c),
         (0x729,0x61c), (0x733,0x627), (0x73b,0x62f))]:
        pair(*tag, f"mov qword ptr {stack(0)}, 3")
        pair(*cmp, f"cmp {reg}, " + ("r15" if native else "qword ptr [r14]"))
        pair(*branch, f"jne {va+start[0 if native else 1]:#x}")
        pair(*mul, f"imul rdi, {reg}, 0x2b8")
        pair(*source, f"lea rsi, {stack(0)}")
        pair(*size, "mov edx, 0x2b8")
    pair(0x6f7, 0x5ef, f"lea {second}, [rbx + 1]")
    pair(0x6fb, 0x5f3, f"mov qword ptr [r14 + 0x10], {second}")
    pair(0x6ff, 0x5f7, f"add {marker}, 2")
    pair(0x703, 0x5fb, f"mov qword ptr {stack(8)}, {marker}")
    pair(0x746, 0x63a, "add rbx, 2")
    pair(0x74a, 0x63e, "mov qword ptr [r14 + 0x10], rbx")
    pair(0x753, 0x513, "mov " + ("rax" if native else "rbp") + ", qword ptr [rsp + 8]")
    out = "rbx" if native else "r12"
    pair(0x758, 0x645, f"mov qword ptr [{out} + 8], " + ("rax" if native else "rbp"))
    pair(0x75c, 0x64a, f"mov word ptr [{out}], 0x1a2")
    for t, o in [(0x7a8, 0x684), (0x7c0, 0x69c)]:
        pair(t, o, f"lea rdi, {stack(0)}")
    return sites


def check_calls(ins, refs, expected):
    result = {}
    for off, i in ins.items():
        if i.mnemonic != "call":
            continue
        if refs is not None:
            if i.op_str == "rbp":
                name = "rbp"
            else:
                field = off+i.size-4
                kind, addend, name = refs[field]
                check(addend == -4 and kind == (4 if i.size == 5 else 9), "call relocation")
        elif i.operands[0].type == capstone.CS_OP_MEM:
            check(i.operands[0].mem.base == capstone.x86.X86_REG_RIP, "call base")
            name = "slot " + hex(i.address+i.size+i.disp)
        else:
            name = i.op_str
        result[hex(off)] = name
    for off, label in expected.items():
        got = result[hex(off)]
        check(label in got if refs is not None else label == got, (hex(off), label, got))
    return result


def reject(fn, *args):
    try:
        fn(*args)
    except ValueError:
        return
    raise ValueError("corruption accepted")


def inspect(code, va, flag, native, lsda, calls):
    sites = operands(code, va, flag, native)
    table = routes(lsda, calls)
    bad = bytearray(lsda)
    bad[0] ^= 1
    reject(routes, bad, calls)
    wrong = dict(calls)
    grows = [0x6cd, 0x71f] if native else [0x5cc, 0x617]
    wrong[grows[0]] = wrong[grows[1]]
    reject(routes, lsda, wrong)
    edits = ([0x39a, 0x5db, 0x5e5, 0x65e, 0x69a, 0x6a2, 0x6b2, 0x6da, 0x6ec,
              0x6ff, 0x70b, 0x729, 0x73b, 0x746, 0x75c] if native else
             [0x2f5, 0x4d8, 0x4e5, 0x533, 0x59c, 0x5a4, 0x5b4, 0x5d1, 0x5e4,
              0x5f7, 0x603, 0x61c, 0x62f, 0x63a, 0x64a])
    ins = disassemble(code, va)
    for off in edits:
        bad = bytearray(code)
        bad[off+ins[off].size-1] ^= 1
        reject(operands, bad, va, flag, native)
    reject(operands, code, va, 0xb9a if flag == 0x170a else 0x170a, native)
    return dict(operands=sites, exception_table=table, edits=list(map(hex, edits)),
                instructions=len(ins), size=len(code), sha256=sha(code))


def compare(node, builds):
    image = ELFFile(io.BytesIO(node))
    fdes = {r["start"]: r for r in eh_frame_records(node)[1]}
    text = image.get_section_by_name(".text")
    def read(va, n):
        offset, = image.address_offsets(va, n)
        return node[offset:offset+n]

    def body(va):
        end = fdes[va]["end"]
        check(text["sh_addr"] <= va < end <= text["sh_addr"] + text.data_size, "text")
        return read(va, end-va)

    def frame(va):
        return read(va, 4+int.from_bytes(read(va, 4), "little")).hex()

    slots = {}
    dyn = image.get_section_by_name(".rela.dyn")
    for r in dyn.iter_relocations():
        va = r["r_offset"]
        if va in (0x64df508, 0x64e5a28):
            sym = image.get_section(dyn["sh_link"]).get_symbol(r["r_info_sym"])
            slots[hex(va)] = [r["r_info_type"], sym.name, r["r_addend"]]
    check(slots == {"0x64df508": [6, "memcpy", 0], "0x64e5a28": [8, "", 0x59630a0]}, slots)
    result = {"node": NODE, "slots": slots, "cases": {}}
    output = bytearray()
    for name, a, caller, flag, policy in CASES:
        native = body(a)
        f = fdes[a]
        check(len(native) == 2109, "target extent")
        xref = disassemble(body(caller), caller)[0x271]
        check(xref.mnemonic == "call" and xref.op_str == hex(a), "caller")
        raw, relocations, obj_frame, obj_lsda = builds[name]
        check(len(raw) == 1769 and len(relocations) == 34, "candidate extent")
        slots_copy = "slot 0x64df508"
        slots_grow = "slot 0x64e5a28"
        targets = {0x253: hex(policy), 0x303: "0x58ec4f0", 0x345: "0x4dc5eb0",
                   0x352: "0x4da81b0", 0x371: slots_copy, 0x38d: "0x4dd7010",
                   0x43d: "0x4ef4560", 0x489: "0x4eff000", 0x566: "0x582c250",
                   0x5ae: "0x4dc85c0", 0x5be: "0x4da4fb0", 0x5f8: "0x421dc00",
                   0x663: slots_copy, 0x6cd: slots_grow, 0x6f1: slots_copy,
                   0x71f: slots_grow, 0x740: slots_copy, 0x7b0: "0x5947550",
                   0x7c8: "0x5947550", 0x7e0: "0x5953470", 0x81d: "0x5953470",
                   0x82a: "0x5957f70"}
        source = {0x1f7: "wide_policy" if name == "high" else "narrow_policy",
                  0x282: "build_row", 0x2a8: "5entry", 0x2b5: "10or_default",
                  0x2d4: "memcpy", 0x2f0: "6insert", 0x307: "Stored",
                  0x321: "4hash", 0x36d: "4find", 0x467: "10or_default",
                  0x4ab: "5entry", 0x4bb: "10or_default", 0x4f8: "metadata",
                  0x538: "memcpy", 0x5cc: "grow_one", 0x5e9: "memcpy",
                  0x617: "grow_one", 0x634: "memcpy", 0x68c: "Journal",
                  0x6a4: "Journal", 0x6c2: "Row", 0x6dc: "Order"}
        target = inspect(native, a, flag, True, read(f["lsda"], 120), {
            0x345:(5,0x812,0), 0x352:(5,0x812,0), 0x38d:(5,0x812,0),
            0x5f8:(5,0x7d5,0), 0x6cd:(6,0x7bd,0), 0x71f:(6,0x7a5,0),
            0x7b0:(5,0x7b7,1), 0x7c8:(5,0x7cf,1)})
        local = inspect(raw, 0, flag, False, obj_lsda, {
            0x2a8:(5,0x6b7,0), 0x2b5:(5,0x6b7,0), 0x2f0:(5,0x6b7,0),
            0x4f8:(6,0x6b7,0), 0x5cc:(5,0x699,0), 0x617:(5,0x681,0),
            0x68c:(5,0x693,1), 0x6a4:(5,0x6b1,1)})
        target.update(f, cie_bytes=frame(f["cie"]), fde_bytes=frame(f["fde"]),
                      calls=check_calls(disassemble(native, a), None, targets))
        refs = {offset: rest for offset, *rest in relocations}
        local.update(raw_offset=len(output), relocations=relocations, unwind=obj_frame,
                     calls=check_calls(disassemble(raw, 0), refs, source))
        diff = [i for i, (x,y) in enumerate(zip(native,raw)) if x != y]
        print(name, hex(a), hex(f["end"]), "caller", hex(xref.address),
              "sites", len(target["operands"]), len(local["operands"]), "controls", 36)
        print("raw same offset", len(raw)-len(diff), "/", len(raw), "target", len(native),
              "tail", len(native)-len(raw), "RELA", len(relocations))
        result["cases"][name] = dict(caller_fde=fdes[caller], site=xref.address,
            target=target, candidate=local, unequal_common_offsets=diff, missing_tail=len(native)-len(raw))
        output.extend(raw)
    return result, output


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()
    node = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(node) == NODE, "node #115")
    print(HERE.name, NODE, sys.version.split()[0], capstone.__version__, elftools.__version__)
    print(subprocess.check_output(["rustc", "+1.95.0", "-Vv"], text=True).strip())
    builds = build()
    check(builds == build(), "builds differ")
    print("Two builds, 11 tests each, including 288 pair cases")
    result, raw = compare(node, builds)
    for name, data in (("records.json", (json.dumps(result, indent=2)+"\n").encode()), ("raw.bin", raw)):
        if args.write:
            (HERE / name).write_bytes(data)
        check((HERE / name).read_bytes() == data, name)


if __name__ == "__main__":
    main()
