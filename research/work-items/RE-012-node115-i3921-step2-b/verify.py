#!/usr/bin/env python3
"""MIT. #3921, one snapshot request across two boxed futures. Static ELF input."""
import argparse
from collections import defaultdict
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone
from elftools.elf.elffile import ELFFile
import elftools

P = Path(__file__).resolve().parent
ROOT = P.parents[2]
W = ROOT / "work/i3921-step2-b"
HARNESS = P.parent / "RE-015-node115-stream-f-logic-wave2-byte-matches/harness"
NODE = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
BASE = "3483a634ba9cdf32ecf21f2831f5073bf8270604"
SHARD = "research/byte-windows/fp-info-api.json"
HIST = "42e15025a1f0eccbe8d0b4268478f3295000425d63b3c15c0ddd69be5c52c7de"
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
RELA = struct.Struct("<QQq")
INNER, CTOR, OUTER = 0x29799D0, 0x297CA50, 0x297DFE0
BOX, ARG, IDROP, ODROP = 0x29E1C90, 0x29EC020, 0x29EE240, 0x29EFEE0
SCOPE = 0x29D2110
CANDIDATES = (INNER, OUTER, ARG, IDROP, ODROP)
NAMES = {INNER: "snapshot inner poll", CTOR: "snapshot constructor", OUTER: "snapshot outer poll",
         BOX: "boxed future drop", ARG: "snapshot argument drop", IDROP: "snapshot inner drop",
         ODROP: "snapshot outer drop"}
RUNTIME = {"_rjem_malloc": 0x6355830, "handle_alloc_error": 0x141E251, "_rjem_sdallocx": 0x635DE30,
           "panic_in_cleanup": 0x1680CAB, "panic_const_async_fn_resumed_panic": 0x1681E80,
           "panic_const_async_fn_resumed": 0x1681E60}


def check(v, why):
    if not v:
        raise ValueError(why)


def one(xs):
    x, = xs
    return x


def sha(b):
    return sha256(b).hexdigest()


def dump(d):
    return (json.dumps(d, indent=2, sort_keys=True) + "\n").encode()


def run(args, cwd):
    return subprocess.check_output(args, cwd=cwd)


def inputs():
    files = [HARNESS / f for f in ("Cargo.toml", "Cargo.lock", "mybin/Cargo.toml",
             "mylib/Cargo.toml", "mylib/src/lib.rs", "mybin/src/main.rs")]
    files += [P / f for f in ("snapshot.rs", "fixtures.rs", "build.sh")]
    result = {str(f.relative_to(ROOT)): sha(f.read_bytes()) for f in files}
    vendor = ROOT / "src/node115-risk-spot-keyed-refresh/vendor"
    for dep in [ROOT / "src/net-utils/vendor/libc-0.2.191", vendor / "tikv-jemallocator-0.6.0",
                one(sorted(vendor.glob("tikv-jemalloc-sys-*")))]:
        paths = [dep / "Cargo.toml", *sorted((dep / "src").rglob("*.rs"))]
        result[str(dep.relative_to(ROOT))] = sha(dump({str(f.relative_to(dep)): sha(f.read_bytes())
                                                       for f in paths}))
    return result


def prepare(d):
    lib = (HARNESS / "mylib/src/lib.rs").read_text()
    main = (HARNESS / "mybin/src/main.rs").read_text()
    check(sha(lib.encode()) == "839ef7e93ba1b81278e0c64e11ce1606241421b99bb8bf76a3b0d232085aea59"
          and sha(main.encode()) == "1f4bef1565c98ce8f58a05910a6662d4eb9b6c547bb26d08fdc70b0fc001b243",
          "Wave 2 source")
    lib = (lib[:lib.index("// 64 B with")] + 'include!("snapshot.rs");\n\n'
           + lib[lib.index("// 16 B (u64"):])
    lib = lib.replace("    def_wa_str_sc!(wa_s64d_unit, qa_s64d_unit, S64Drop, RUnit, 53);", "")
    lib = lib.replace("aa!(S64Drop, RUnit, 53);", "aa!(Snapshot, Reply, 53);")
    main = main.replace("fn main()", "#[no_mangle] pub fn exercise()")
    start = "    let _ = std::hint::black_box(AbciStateInfoHandler::wa_"
    main = (main[:main.index(start + "s64d_unit")]
            + "    h.cancel(std::hint::black_box(Snapshot::default()), s);\n"
            + main[main.index(start + "a9b_"):])
    check("S64Drop" not in lib + main, "dummy gone")
    (d / "lib.rs").write_text(lib)
    (d / "main.rs").write_text(main)
    (d / "snapshot.rs").write_bytes((P / "snapshot.rs").read_bytes())


def build(d, plain=False):
    d.mkdir()
    prepare(d)
    flags = ["--cfg", "plain"] if plain else []
    print("bash build.sh <root>", *flags, flush=True)
    run(["bash", P / "build.sh", ROOT, *flags], d)
    archive = (d / "libmybin.a").read_bytes()
    pos, objects = 8, []
    check(archive[:8] == b"!<arch>\n", "rustc staticlib")
    while pos < len(archive):
        size = int(archive[pos+48:pos+58])
        data = archive[pos+60:pos+60+size]
        if data.startswith(b"\x7fELF") and b"..file_snapshot.." in data:
            objects.append(data)
        pos += 60 + size + size % 2
    obj = one(objects)
    print("  ThinLTO object", sha(obj), len(obj))
    return obj, {f: sha((d / f).read_bytes()) for f in
                 ("lib.rs", "main.rs", "liblibc.rlib", "libtikv_jemalloc_sys.rlib",
                  "libtikv_jemallocator.rlib", "libmylib.rlib", "libmybin.a")}


def asm(data, va):
    rows = {i: (m + " " + op).strip() for i, _, m, op in MD.disasm_lite(data, va)}
    check(sum(s for _, s, _, _ in MD.disasm_lite(data, va)) == len(data), hex(va))
    return rows


class Target:
    def __init__(self):
        self.b = NODE.read_bytes()
        check(sha(self.b) == SHA, "wrong target")
        f = self.elf = ELFFile(BytesIO(self.b))
        self.s = {sec.name: sec for sec in f.iter_sections()}
        dyn = self.s[".rela.dyn"]
        self.rel = {a: (k, b) for a, k, b in RELA.iter_unpack(dyn.data())}
        self.at = {a: dyn["sh_addr"] + i*24 for i, (a, _, _) in enumerate(RELA.iter_unpack(dyn.data()))}
        hdr = self.s[".eh_frame_hdr"]
        h = hdr["sh_addr"]
        raw = hdr.data()
        check(raw[:4] == b"\x01\x1b\x03\x3b" and len(raw) == 12+8*struct.unpack_from("<I", raw, 8)[0],
              "unwind search table encoding")
        self.frames, self.sizes = {}, defaultdict(list)
        for x, y in struct.iter_unpack("<ii", raw[12:]):
            va, fd = h+x, h+y
            delta, size = struct.unpack("<iI", self.read(".eh_frame", fd+8, 8))
            check(fd+8+delta == va, "indexed PC")
            self.frames[va] = (fd, size)
            self.sizes[size].append(va)
        self.got = {name: self.slot(".got", va) for name, va in RUNTIME.items()}
        self.plt = self.unwind()

    def read(self, section, va, size):
        s = self.s[section]
        k = va-s["sh_addr"]
        check(0 <= k <= s["sh_size"]-size, (section, hex(va)))
        off = s["sh_offset"]+k
        return self.b[off:off+size]

    def code(self, va):
        return self.read(".text", va, self.frames[va][1])

    def slot(self, section, dest):
        s = self.s[section]
        return one(a for a, row in self.rel.items() if row == (8, dest)
                   and s["sh_addr"] <= a < s["sh_addr"]+s["sh_size"])

    def unwind(self):
        syms = self.s[".dynsym"]
        slot = one(a for a, k, _ in RELA.iter_unpack(self.s[".rela.plt"].data())
                   if k & 0xffffffff == 7 and syms.get_symbol(k >> 32).name == "_Unwind_Resume")
        p = self.s[".plt"]
        b, base = p.data(), p["sh_addr"]
        return one(base+i for i in range(0, len(b)-5, 16) if b[i:i+2] == b"\xff\x25"
                   and base+i+6+struct.unpack_from("<i", b, i+2)[0] == slot)

    def location(self, line, column):
        path = b"info_server/src/abci_state_info_handler.rs"
        section = self.s[".data.rel.ro"]
        key = struct.pack("<QII", len(path), line, column)
        b, start, hits = section.data(), 0, []
        while (i := b.find(key, start)) >= 0:
            va = section["sh_addr"] + i - 8
            kind, ptr = self.rel.get(va, (0, 0))
            if kind == 8 and self.read(".rodata", ptr, len(path)) == path:
                hits.append(va)
            start = i+1
        return one(hits)

    def frame(self, pc):
        va, size = self.frames[pc]
        length, back = struct.unpack("<II", self.read(".eh_frame", va, 8))
        raw = self.read(".eh_frame", va, length+4)
        cie = va+4-back
        clen, = struct.unpack("<I", self.read(".eh_frame", cie, 4))
        c = self.read(".eh_frame", cie, clen+4)
        if raw[16] == 4:
            check(c[8:15] == b"\x01zPLR\x00\x01" and c[23:25] == b"\x1b\x1b", "PC/LSDA encoding")
            lsda = va+17+struct.unpack_from("<i", raw, 17)[0]
        else:
            check(raw[16] == 0 and c[8:12] == b"\x01zR\x00" and c[16] == 27, "PC encoding")
            lsda = None
        return dict(va=va, end=pc+size, cie=cie, cie_hex=c.hex(), lsda=lsda, raw=raw.hex())


class Model:
    def __init__(self, obj):
        f = ELFFile(BytesIO(obj))
        sections = list(f.iter_sections())
        syms = f.get_section_by_name(".symtab")
        self.sections = {s.name: s for s in sections}
        self.names = {}
        for symbol in syms.iter_symbols():
            i = symbol["st_shndx"]
            if symbol["st_info"]["type"] != "STT_FUNC" or not isinstance(i, int):
                continue
            s = sections[i]
            name = s.name
            if "file_snapshot" in name:
                va = ODROP if "drop_in_place" in name else OUTER if "closure" in name else CTOR
            elif "snapshot_query" in name:
                va = IDROP if "drop_in_place" in name else INNER
            elif "drop_in_place$LT$mylib..Snapshot$GT$" in name:
                va = ARG
            elif "drop_in_place$LT$core..pin..Pin" in name:
                va = BOX
            else:
                continue
            check(va not in self.names and symbol["st_size"] == s.data_size
                  and symbol["st_value"] == 0, name)
            self.names[va] = name
        check(self.names.keys() == NAMES.keys(), "one object, seven symbols")
        self.refs = defaultdict(list)
        for sec in sections:
            if sec["sh_type"] != "SHT_RELA":
                continue
            key = sections[sec["sh_info"]].name
            for r in sec.iter_relocations():
                sym = syms.get_symbol(r["r_info_sym"])
                name = sym.name or sections[sym["st_shndx"]].name
                self.refs[key].append(dict(offset=r["r_offset"], kind=r["r_info_type"],
                                           addend=r["r_addend"], symbol=name))

    def code(self, va):
        return self.sections[self.names[va]].data()

    def frame(self, n, pc):
        frame = n.frame(pc)
        sec = self.names[pc]
        rels = self.refs[".eh_frame"]
        ref = one(r for r in rels if r["symbol"] == sec)
        a = ref["offset"]-8
        b = self.sections[".eh_frame"].data()
        size = struct.unpack_from("<I", b, a)[0]+4
        chunk = bytearray(b[a:a+size])
        frame["object"] = chunk.hex()
        check(ref["kind"] == 2 and ref["addend"] == 0, "frame code relocation")
        struct.pack_into("<Ii", chunk, 4, frame["va"]+4-frame["cie"], pc-frame["va"]-8)
        if frame["lsda"]:
            name = sec.replace(".text.", ".gcc_except_table.")
            r = one(r for r in rels if r["offset"] == a+17)
            check((r["kind"], r["addend"], r["symbol"]) == (2, 0, name), "LSDA relocation")
            struct.pack_into("<i", chunk, 17, frame["lsda"]-frame["va"]-17)
            lsda = self.sections[name].data()
            check(not self.refs[name] and lsda == n.read(".gcc_except_table", frame["lsda"], len(lsda)),
                  "exception table")
            frame["lsda_hex"] = lsda.hex()
            frame["call_sites"] = call_sites(lsda)
            if pc == OUTER:
                check([302, 16, 419, 0] in frame["call_sites"]
                      and [202, 3, 395, 0] in frame["call_sites"], "allocation and poll landing pads")
        check(chunk.hex() == frame["raw"], "placed FDE")
        return frame


def data_bindings(n, m):
    data, bindings = [], {}
    # Identify both trait objects by their own object-file section relocations.
    for drop, poll in [(IDROP, INNER), (ODROP, OUTER)]:
        sym = one(k for k, v in m.refs.items() if k.startswith(".data.rel.ro.")
                  and [r["symbol"] for r in v] == [m.names[drop], m.names[poll]])
        refs = m.refs[sym]
        check([(r["offset"], r["kind"], r["addend"]) for r in refs] == [(0, 1, 0), (24, 1, 0)],
              "vtable object references")
        slot = bindings[sym] = n.slot(".data.rel.ro", drop)
        obj = m.sections[sym].data()
        check(len(obj) == 32 and obj[:8] == obj[24:] == bytes(8), "vtable layout")
        rels = [dict(offset=i, width=8, kind=8, addend=dest) for i, dest in [(0, drop), (24, poll)]]
        # On disk a PIE has zero slots. Compare all three fields of each dynamic record too.
        dyn = b"".join(RELA.pack(slot+r["offset"], 8, r["addend"]) for r in rels)
        check(n.at[slot+24] == n.at[slot]+24, "consecutive dynamic records")
        data.append((slot, ".data.rel.ro", obj, rels, refs, NAMES[poll]+" vtable"))
        data.append((n.at[slot], ".rela.dyn", dyn, [], [], NAMES[poll]+" vtable relocations"))
    table = m.names[OUTER].replace(".text.", ".rodata.")
    refs = m.refs[table]
    check(m.sections[table].data() == bytes(16) and [r["offset"] for r in refs] == [0, 4, 8, 12]
          and all(r["kind"] == 2 and r["symbol"] == m.names[OUTER] for r in refs), "PC32 table")
    dest = [OUTER+r["addend"]-r["offset"] for r in refs]
    check(all(a in asm(m.code(OUTER), OUTER) for a in dest), "compiler switch boundaries")
    ro = n.s[".rodata"]
    base, b = ro["sh_addr"], ro.data()
    # Search by the first three state destinations. Predict the resume cell separately.
    hits = [base+i*4 for i, (x,) in enumerate(struct.iter_unpack("<i", b))
            if base+i*4+x == dest[0] and b[i*4+4:i*4+12] ==
            struct.pack("<ii", *(a-base-i*4 for a in dest[1:3]))]
    start = bindings[table] = one(hits)
    cells = struct.pack("<4i", *(x-start for x in dest))
    data.append((start, ".rodata", cells, [], refs, "snapshot outer poll resume table"))
    for pc, i, line, col in [(INNER, 105, 82, 16), (INNER, 136, 81, 12),
                             (OUTER, 323, 127, 12), (OUTER, 336, 127, 12)]:
        r = one(r for r in m.refs[m.names[pc]] if r["offset"] == i)
        sec = r["symbol"]
        check(sec.startswith(".data.rel.ro.") and m.sections[sec].data_size == 24
              and len(m.refs[sec]) == 1 and m.refs[sec][0]["kind"] == 1, "Location shape")
        addr = n.location(line, col)
        check(bindings.setdefault(sec, addr) == addr, "distinct diagnostic roles")
    return data, bindings


def call_sites(b):
    # These rustc tables omit LPStart and encode all call site fields with ULEB128.
    check(b[0] == 255 and b[1] in (155, 255), "LSDA header")
    pos = 2

    def number():
        nonlocal pos
        value = 0
        for shift in range(0, 64, 7):
            c = b[pos]
            pos += 1
            value |= (c & 127) << shift
            if c < 128:
                return value
        raise ValueError("LSDA width")

    if b[1] != 255:
        number()
    check(number() == 1, "call-site encoding")
    length = number()
    end = pos+length
    sites = []
    while pos < end:
        sites.append([number() for _ in range(4)])
    check(pos == end, "call-site bounds")
    return sites


def compare_code(model, n, pc):
    raw = model.code(pc)
    diffs = differences(raw, n.code(pc))
    refs = model.refs[model.names[pc]]
    masked = {r["offset"]+j for r in refs for j in range(4)}
    check(not set(diffs)-masked and len(masked) == 4*len(refs), "non-relocation differences")
    return diffs, masked


def place(raw, start, refs):
    b = bytearray(raw)
    for r in refs:
        i = r["offset"]
        check(b[i:i+4] == bytes(4), "four zero object bytes")
        struct.pack_into("<i", b, i, r["binding"]+r["addend"]-(start+i))
    return bytes(b)


def differences(a, b):
    check(len(a) == len(b), "full extent")
    return [i for i, (x, y) in enumerate(zip(a, b)) if x != y]


def resolve(m, n, bindings):
    bindings = {**bindings, **{s: pc for pc, s in m.names.items()}, "_Unwind_Resume": n.plt}
    rows, shifted = [], 0
    for pc, label in NAMES.items():
        key = m.names[pc]
        raw, target = m.code(pc), n.code(pc)
        diffs, masked = compare_code(m, n, pc)
        refs = []
        for r in m.refs[key]:
            k, sym, i = r["kind"], r["symbol"], r["offset"]
            check(k in (2, 4, 9) and r["addend"] == -4, "code RELA")
            if k == 9:
                addr = n.got[one(x for x in RUNTIME if sym.endswith(x))]
            elif k == 4 and "with_abci_state" in sym:
                check(pc == INNER and i == 117, "lock call")
                addr = SCOPE
            else:
                addr = bindings[sym]
            check(k == 9 or (k == 4) == (sym.startswith(".text.") or sym == "_Unwind_Resume"),
                  "call versus data")
            refs.append(dict(**r, binding=addr, width=4))

        def compatible(a):
            return all(raw[j] == t for j, t in enumerate(n.code(a)) if j not in masked)
        pool = n.sizes[len(raw)]
        hits = [a for a in pool if compatible(a)]
        check(hits == [pc] or (pc == BOX and pc in hits), "unique unmasked FDE "+hex(pc))
        out = place(raw, pc, refs)
        check(out == target, "placed "+hex(pc))
        for idx, r in enumerate(refs):
            bad = refs.copy()
            bad[idx] = dict(r, binding=r["binding"]+1)
            check(place(raw, pc, bad) != target, "shifted reference")
            shifted += 1
        instructions = asm(target, pc)
        rows.append(dict(start=pc, end=pc+len(raw), label=label, symbol=key, object_hex=raw.hex(),
                         raw_equal=len(raw)-len(diffs), raw_differences=diffs, object_sha256=sha(raw),
                         same_size=len(pool), compatible=hits, placed_equal=len(out),
                         placed_hex=out.hex(), target_sha256=sha(target), relocations=refs,
                         disassembly={hex(a): s for a, s in instructions.items()}, frame=m.frame(n, pc)))
        print(f"{pc:#x} {label} raw {len(raw)-len(diffs)}/{len(raw)} "
              f"RELA {len(refs)} compatible {len(hits)}/{len(pool)} placed {len(out)}/{len(raw)}")
    print("rejected shifted bindings", shifted)
    return rows


def edges(n):
    # No target machine code is executed. Verify the static join from the service and
    # the separate reverse witness for the one call through the synthetic lock boundary.
    service, parent = 0x29738E0, 0x29EBCA0
    check(n.rel[0x6441E80] == (8, parent) and n.rel[0x6441E98] == (8, service), "service pair")
    jt = 0x600A70
    state3 = jt+struct.unpack("<i", n.read(".rodata", jt+12, 4))[0]
    check(state3 == 0x29EBD24, "service drop state 3")
    probes = {
        parent: {0x29EBCA1: "movzx eax, byte ptr [rdi + 0xb3]", 0x29EBD24: "mov rax, qword ptr [rdi + 0xd0]",
                 0x29EBD2E: "mov rsi, qword ptr [rdi + 0xd8]", 0x29EBD38: f"call {BOX:#x}",
                 0x29EBD3D: "mov byte ptr [rbx + 0xc9], 0", 0x29EBD44: "mov word ptr [rbx + 0xc5], 0"},
        service: {0x2976BBA: f"call {CTOR:#x}", 0x2976BC2: "mov qword ptr [rbx + 0xd0], rax",
                  0x2976BD0: "mov qword ptr [rbx + 0xd8], rax", 0x2976BDB: "jmp 0x2973f70",
                  0x2973F73: "call qword ptr [rax + 0x18]", 0x2973F76: "test al, al",
                  0x2973F78: "je 0x2975716", 0x2975724: f"call {BOX:#x}"},
        BOX: {0x29E1C9B: "mov rax, qword ptr [rsi]", 0x29E1CA6: "call rax"},
        ODROP: {0x29EFEE5: "movzx eax, byte ptr [rdi + 0x68]", 0x29EFEEB: "je 0x29eff3a",
                0x29EFF09: "call rax", 0x29EFF3A: "mov rsi, qword ptr [rdi + 0x18]",
                0x29EFF67: "mov rsi, qword ptr [rdi]"},
        IDROP: {0x29EE241: "cmp byte ptr [rdi + 0x58], 0", 0x29EE249: "mov rsi, qword ptr [rdi + 0x18]",
                0x29EE276: "mov rsi, qword ptr [rdi]"},
        OUTER: {0x297E006: "mov byte ptr [rbx + 0x69], 0", 0x297E0AA: "call qword ptr [rax + 0x18]",
                0x297E0B2: "test al, al", 0x297E0B4: "jne 0x297e0fb", 0x297E0CA: "call rax",
                0x297E0D1: "mov r14b, 1", 0x297E0FB: "mov byte ptr [rbx + 0x68], r14b",
                0x297E189: f"call {ARG:#x}", 0x297E18E: "cmp byte ptr [rbx + 0x69], 0",
                0x297E197: f"call {ARG:#x}", 0x297E19C: "mov byte ptr [rbx + 0x68], 2"},
        INNER: {0x2979A44: f"call {SCOPE:#x}", 0x2979A49: "mov byte ptr [rbx + 0x58], 1",
                0x2979A4D: "xor eax, eax", 0x2979A54: "ret"},
        SCOPE: {0x29D21B4: "jmp 0x2a41780", 0x29D2930: "call 0x2a41780"},
        0x2A41780: {0x2A4198D: "call 0x273bd20", 0x2A41A5F: "call 0x273bd20", 0x2A41E3B: f"call {ARG:#x}"},
    }
    records = {}
    for pc, wanted in probes.items():
        code = n.code(pc)
        ins = asm(code, pc)
        if pc == OUTER:
            check([a for a, op in ins.items() if "rbx + 0x69]" in op] == [0x297E006, 0x297E18E]
                  and ins[0x297E051] == "je 0x297e10e"
                  and ins[0x297E186] == "mov rdi, rsp"
                  and ins[0x297E192] == "je 0x297e19c", "moved argument cleanup")
        if pc == INNER:
            check([a for a, op in ins.items() if op == "ret"] == [0x2979A54], "only ready return")
        if pc == service:
            check(0x2976BD0 + struct.unpack_from("<i", code, 0x2976BCC-pc)[0] ==
                  n.slot(".data.rel.ro", ODROP), "service installs the outer pair")
        if pc == parent:
            check(0x29EBCB5 + struct.unpack_from("<i", code, 17)[0] == jt, "service table")
        for addr, expected in wanted.items():
            check(ins.get(addr) == expected, (hex(addr), ins.get(addr), expected))
        records[hex(pc)] = dict(sha256=sha(code), frame=n.frame(pc),
                                sites={hex(a): ins[a] for a in wanted})
    return records


def fixture(d, sizes):
    print("rustc +1.95.0 --edition=2021 -Ccodegen-units=1 -O (fixture library and driver)")
    cmd = ["rustc", "+1.95.0", "--edition=2021", "-Ccodegen-units=1", "-O"]
    run(cmd+["--crate-name", "mylib", "--crate-type", "rlib", "--cfg", "fixture", "lib.rs",
             "-o", "libfixture.rlib"], d)
    run(cmd+[P/"fixtures.rs", "--extern", "mylib=libfixture.rlib", "-o", "fixture"], d)
    rows = run(["./fixture"], d).decode().splitlines()
    seen = set()
    for line in rows:
        variant, path, stage, frame, events = line.split()
        # Snapshot releases coin before path, then the active boxes from inside out.
        # The two frame layouts come from #115 vtables. String buffers align to 1.
        expected = ([(19, 1)] if variant == "coin" else []) + ([(int(path), 1)] if int(path) else [])
        if stage != "outer":
            expected.append(sizes[INNER])
        if stage != "inner":
            expected.append(sizes[OUTER])
        check(int(frame) == expected[-1][0] and events == "".join(f"{s*16+a:03x}" for s, a in expected).lstrip("0"),
              (line, expected))
        seen.add((variant, path, stage))
    check(seen == {(v, p, s) for v in ("ref", "none", "empty", "coin") for p in ("0", "1", "100")
                   for s in ("outer", "inner", "ready")} and len(rows) == 36, "fixture coverage")
    print("36/36 Rust release traces matched")
    return rows


def candidates(n, rows, data):
    # This baseline is immutable even if coordinators register the new candidates.
    shard = (ROOT / SHARD).read_bytes() if (ROOT / SHARD).exists() else b""
    if sha(shard) != HIST:
        shard = run(["git", "show", BASE+":"+SHARD], ROOT)
    check(sha(shard) == HIST, "historical shard")
    old = {r["start"]: r for r in json.loads(shard)["windows"]}
    out = bytearray()
    evidence = str((P/"records.json").relative_to(ROOT))
    proposal = dict(schema_version=1, windows=[], data_windows=[])
    def common(label, payload):
        src = dict(encoding="binary", path=str((P/"placed.bin").relative_to(ROOT)),
                   offset=len(out), length=len(payload), body_sha256=sha(payload))
        out.extend(payload)
        return dict(label="Info API fileSnapshot "+label, component="info-api", target="node115",
                    source_kind="Independent Rust 1.95.0 ThinLTO, explicit ELF placement",
                    source=src, target_body_sha256=sha(payload), evidence=evidence, relocations=None)
    before = 0
    for r in rows:
        va = r["start"]
        if va not in CANDIDATES:
            continue
        prior = old[va]
        source = prior["source"]
        off, size = source["offset"], r["end"]-va
        b = (ROOT/source["path"]).read_bytes()[off:off+size]
        check(sha(b) == source["body_sha256"] and r["end"] == prior["end"]
              and r["target_sha256"] == prior["target_body_sha256"], "prior identity")
        r["prior_differences"] = differences(b, n.code(va))
        before += size-len(r["prior_differences"])
        inputs = common(r["label"], bytes.fromhex(r["placed_hex"]))
        proposal["windows"].append(dict(**inputs, id=prior["id"], start=va, end=r["end"],
            boundary_basis="Full header-indexed #115 FDE and full rustc STT_FUNC section",
            prior_candidate=prior))
    print("five existing rows", before, "->", len(out), "placed bytes, no new code extent")
    records = []
    for i, (va, section, b, dyn, refs, label) in enumerate(data):
        check(b == n.read(section, va, len(b)), label)
        check({slot: row for slot, row in n.rel.items() if va <= slot < va+len(b)} ==
              {va+r["offset"]: (r["kind"], r["addend"]) for r in dyn}, "dynamic addends")
        records.append(dict(start=va, section=section, placed_hex=b.hex(),
                            relocations=dyn, object_relocations=refs))
        entry = common(label, b)
        if dyn:
            entry["relocations"] = dict(path=evidence, pointer=["data", i, "relocations"])
        proposal["data_windows"].append(dict(**entry, id=f"node115-info-snapshot-{va:x}",
            address=va, size=len(b), section=section,
            boundary_basis="Complete Rust switch or vtable section, or its two Elf64_Rela records"))
        print(f"{va:#x} {section} {len(b)}/{len(b)} dynamic {len(dyn)}")
    return records, proposal, bytes(out)


def audit(n, proposal, data):
    sys.path.insert(0, str(ROOT / "tools"))
    from byte_progress import compare, compare_data
    live = json.loads((ROOT/"research/byte-windows.json").read_bytes())
    touched = {w["start"]: w for w in live["windows"] if w["start"] in CANDIDATES}
    for path in live["shards"]:
        for w in json.loads((ROOT/path).read_bytes())["windows"]:
            if w["start"] in CANDIDATES:
                check(w["start"] not in touched, "duplicate live row")
                touched[w["start"]] = w
    for w in proposal["windows"]:
        current = touched[w["start"]]
        check(current["id"] == w["id"] and current["end"] == w["end"], "live bounds")
        s = w["source"]
        payload = (ROOT/s["path"]).read_bytes()[s["offset"]:][:s["length"]]
        check(compare(payload, n.code(w["start"]), [])["raw_equal"], "code candidate")
        state = "previous" if current["source"] == w["prior_candidate"]["source"] else "changed"
        print("live", w["id"], state)
    reg = json.loads((ROOT/"research/data-windows.json").read_bytes())
    entries = list(reg.get("data_windows", []))
    for path in reg["shards"]:
        entries.extend(json.loads((ROOT/path).read_bytes())["data_windows"])
    for w, r in zip(proposal["data_windows"], data, strict=True):
        a, size = w["address"], w["size"]
        overlap = [x["id"] for x in entries if x["address"] < a+size and x["address"]+x["size"] > a]
        print("live data", hex(a), "overlaps", overlap)
        s = w["source"]
        b = (ROOT/s["path"]).read_bytes()[s["offset"]:][:size]
        check(compare_data(b, n.read(w["section"], a, size), r["relocations"], n.rel, a)["raw_equal"],
              "data candidate")
    print("repository comparison accepted five code and five data candidates")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    W.mkdir(parents=True, exist_ok=True)
    os.environ.update(TMPDIR=str(W), CARGO_NET_OFFLINE="true", RUSTUP_AUTO_INSTALL="0",
                      RUSTUP_NO_UPDATE_CHECK="1", RAYON_NUM_THREADS="1", CARGO_BUILD_JOBS="1")
    n = Target()
    version = run(["rustc", "+1.95.0", "-vV"], ROOT).decode().strip()
    print(P.name, "#3921", BASE, SHA, flush=True)
    print(version)
    print("Python", sys.version.split()[0], "Capstone", capstone.__version__,
          "pyelftools", elftools.__version__, flush=True)
    witnesses = edges(n)
    paths = inputs()
    with tempfile.TemporaryDirectory(dir=W) as name:
        a, b, ctrl = [Path(name)/x for x in ("first", "second", "plain")]
        first, h1 = build(a)
        second, h2 = build(b)
        check(first == second and h1 == h2, "independent objects, inputs and archives")
        print("two identical selected objects, Rust libraries and archives", h1["libmybin.a"])
        m = Model(first)
        data, bindings = data_bindings(n, m)
        rows = resolve(m, n, bindings)
        records, proposal, placed = candidates(n, rows, data)
        sizes = {poll: struct.unpack_from("<QQ", n.read(".data.rel.ro", n.slot(".data.rel.ro", drop), 32), 8)
                 for poll, drop in [(INNER, IDROP), (OUTER, ODROP)]}
        traces = fixture(a, sizes)
        variant, _ = build(ctrl, True)
        alt = Model(variant)
        miss = alt.code(OUTER)
        check(len(miss) == 448 and len(miss) != len(n.code(OUTER)), "plain reply extent")
        print("rejected () reply", len(miss), "vs", len(n.code(OUTER)))
        check(not any("rbx + 0x69]" in op for op in asm(miss, OUTER).values())
              and sum(r["symbol"] == alt.names[ARG] for r in alt.refs[alt.names[OUTER]]) == 1,
              "plain reply loses flag and one argument cleanup")
        negatives = dict(plain_outer=dict(size=len(miss), object_hex=miss.hex(),
                                          refs=alt.refs[alt.names[OUTER]]))
        # Exercise the actual checker with a non-relocation mutation and a shortened FDE.
        bad = bytearray(first)
        off = m.sections[m.names[OUTER]]["sh_offset"]
        bad[off+0x29] ^= 1
        changed = Model(bytes(bad))
        check(asm(changed.code(OUTER), OUTER)[0x297E006] == "mov byte ptr [rbx + 0x69], 1",
              "flag mutation must set frame ownership")
        for test, model, msg in [("changed flag value", changed, "non-relocation differences"),
                                 ("short poll", alt, "full extent")]:
            try:
                compare_code(model, n, OUTER)
            except ValueError as err:
                check(str(err) == msg, test)
                print("rejected", test, msg)
            else:
                raise ValueError(test)
        # The same amount of vtable storage can route to a different pair.
        # Swap only the inner poll in the dynamic records, preserving their layouts.
        poll_rela = next(x[2] for x in data if x[1] == ".rela.dyn")
        check(RELA.unpack_from(poll_rela, 24)[2] == INNER, "inner poll binding")
        switched = poll_rela[:-8]+struct.pack("<Q", OUTER)
        check(switched != n.read(".rela.dyn", n.at[n.slot(".data.rel.ro", IDROP)], 48),
              "wrong poll was accepted")
        damaged = bytearray(first)
        ex = m.sections[m.names[OUTER].replace(".text.", ".gcc_except_table.")]
        damaged[ex["sh_offset"]+19] ^= 1
        try:
            Model(bytes(damaged)).frame(n, OUTER)
        except ValueError as err:
            check(str(err) == "exception table", err)
            print("rejected changed LSDA and swapped poll")
        else:
            raise ValueError("unchanged unwind")
        for va, sec, payload, _, _, _ in data:
            for i in range(len(payload)):
                corrupt = bytearray(payload)
                corrupt[i] ^= 1
                check(corrupt != n.read(sec, va, len(payload)), "data bit")
        print("rejected", sum(len(x[2]) for x in data), "data byte mutations")
        record = dict(work_item=P.name, base=BASE, target=SHA, rustc=version, inputs=paths,
                      build=h1, model_sha256=sha(first), prior_shard_sha256=HIST,
                      service=witnesses, runtime_slots=n.got, unwind=n.plt,
                      records=rows, data=records, controls=negatives, traces=traces)
        for file, payload in [("records.json", dump(record)), ("candidates.json", dump(proposal)),
                              ("placed.bin", placed)]:
            if args.record:
                (P/file).write_bytes(payload)
            check((P/file).read_bytes() == payload, file)
            print(file, sha(payload))
        if args.audit:
            audit(n, proposal, records)
    print("PASS")


if __name__ == "__main__":
    main()
