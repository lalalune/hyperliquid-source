"""Offline RE-002 Rayon StackJob boundary replay. Run from repository root."""
import bisect
import collections
import hashlib
import json
import re
import struct
import subprocess
import tempfile
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")

HERE = Path(__file__).resolve().parent
SRC = Path("src/net-utils/vendor/rayon-core-1.12.1/src")
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
digest = lambda data: hashlib.sha256(data).hexdigest()


def compile_site():
    for name, expected in [
        ("job", "06de0c2add2e303b6383bf11f5f0d75775c1efe6aa7bc16de3992117f1012f09"),
        ("unwind", "7baa4511467d008b14856ea8de7ced92b9251c9df4854f69c81f7efc3cf0cd6c"),
        ("registry", "bcfedc6d51eade2bedc30271ab8b21e98700e45f74bd8967d02ae6fe17f73a94"),
    ]:
        assert digest((SRC / (name + ".rs")).read_bytes()) == expected
    with tempfile.TemporaryDirectory(dir="work") as tmp:
        p = Path(tmp)
        lines = (SRC / "job.rs").read_text().splitlines(True)
        # Retain StackJob and JobResult, omitting unrelated queue and heap jobs.
        (p / "job.rs").write_text("".join(
            "\n" if i in (3, 7) or 125 <= i <= 215 else line
            for i, line in enumerate(lines[:235], 1)))
        for f in (SRC / "unwind.rs", HERE / "probe.rs"):
            (p / f.name).write_bytes(f.read_bytes())
        subprocess.run(["rustc", "+1.95.0", "--crate-type", "lib", "--edition", "2021",
                        "-O", "--emit=obj", "probe.rs"], cwd=p, check=True)
        with (p / "probe.o").open("rb") as stream:
            obj = ELFFile(stream)
            rel, = [s for s in obj.iter_sections() if s.name.startswith(".rela.text")
                    and "StackJob" in s.name and "execute" in s.name]
            syms = obj.get_section(rel["sh_link"])
            fields = {r["r_offset"]: r for r in rel.iter_relocations()}
            got, = [i for i, r in fields.items()
                    if syms.get_symbol(r["r_info_sym"]).name.endswith("13unwrap_failed")]
            start = got - 9
            pc = fields[start + 3]
            assert [(r["r_info_type"], r["r_addend"]) for r in (pc, fields[got])] == [(2, -4), (9, -4)]
            loc = obj.get_section(syms.get_symbol(pc["r_info_sym"])["st_shndx"])
            assert struct.unpack("<QII", loc.data()[8:]) == (6, 119, 46)
            path, = obj.get_section_by_name(".rela" + loc.name).iter_relocations()
            sym = syms.get_symbol(path["r_info_sym"])
            off = sym["st_value"] + path["r_addend"]
            assert obj.get_section(sym["st_shndx"]).data()[off:off+6] == b"job.rs"
            raw = obj.get_section(rel["sh_info"]).data()[start:start+13]
            print("StackJob execute +%#x" % start, raw.hex(), "PC32+3 GOTPCREL+9 job.rs:119:46")
            return raw


def linked(raw, site, loc, got):
    code = bytearray(raw)
    for off, target in [(3, loc), (9, got)]:
        struct.pack_into("<i", code, off, target - 4 - (site + off))
    return code


def check_site(code, site, loc, got):
    if linked(raw, site, loc, got) != code:
        raise ValueError("relocated source mismatch")


print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), "capstone", capstone.__version__)
raw = compile_site()
inv = json.loads((HERE.parent / "RE-002-node115-vendor-inventory/inventory.json").read_text())
prov = json.loads((HERE.parent / "RE-002-build-provenance/provenance-115.json").read_text())
node = Path(inv["target"]["path"])
b = node.read_bytes()
assert digest(b) == inv["target"]["sha256"] == SHA
print(node, SHA)
with node.open("rb") as f:
    elf = ELFFile(f)
    assert elf["e_machine"] == "EM_X86_64"
    text, ro, data, rela, eh = [elf.get_section_by_name(n) for n in
                               (".text", ".rodata", ".data.rel.ro", ".rela.dyn", ".eh_frame")]
    bindings = {v: a for v, typ, a in struct.iter_unpack("<QQq", rela.data()) if typ == 8}


def read(sec, addr, size):
    delta = addr - sec["sh_addr"]
    assert 0 <= delta <= sec["sh_size"] - size
    pos = sec["sh_offset"] + delta
    return b[pos:pos+size]


row, = [x for x in inv["vendored"] if x["directory"] == "rayon-core"]
fact, = [x for x in prov["facts"] if x["key"] == "crate.z_vendor_dir"
         and x["value"]["dir"] == "rayon-core"]
assert row["version_in_path"] is fact["value"]["version_in_path"] is None
prefix = (inv["build_root"] + "/z_vendor/rayon-core/").encode()
paths = {m.start(): m[0] for m in re.finditer(re.escape(prefix) + rb"src/[^\0]+\.rs(?=\0)", b)}
assert sorted(x[len(prefix):].decode() for x in paths.values()) == row["source_files"]
assert len(paths) == fact["evidence"]["occurrences"] == 5
assert min(paths) + prefix.index(b"z_vendor") == int(fact["evidence"]["file_offset"], 16)
assert all(read(ro, addr, len(path)) == path for addr, path in paths.items())
locations = {}
for va, ptr in bindings.items():
    if ptr in paths:
        n, line, col = struct.unpack("<QII", read(data, va+8, 16))
        assert n == len(paths[ptr])
        locations[va] = (paths[ptr][len(prefix):], line, col)
sites = {v for v, key in locations.items() if key == (b"src/job.rs", 119, 46)}
assert len(sites) == 4
print("paths", len(paths), "RELATIVE locations", len(locations), "unique", len(set(locations.values())))
prior = (HERE.parent / "RE-002-node115-rayon-link/linked-text.bin").read_bytes()
assert len(prior) == 33280 and read(text, 0x5bbbb60, len(prior)) == prior
print("prior linked text", len(prior), digest(prior))

bounds = {}
for line in Path("work/index/node-115-fde.tsv").read_text().splitlines()[1:]:
    start, end, size, section, fde, cie, *_ = line.split("\t")
    if section == ".text":
        bounds[int(start, 16)] = (int(end, 16), int(fde, 16), int(cie, 16))
starts = sorted(bounds)
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
decoded = {}


def body(addr):
    start = starts[bisect.bisect_right(starts, addr)-1]
    end, fde, cie = bounds[start]
    assert start <= addr < end
    if start not in decoded:
        length, back, rel, size = struct.unpack("<IIiI", read(eh, fde, 16))
        assert length >= 12 and fde + 4 - back == cie
        assert fde + 8 + rel == start and start + size == end
        ins = list(md.disasm(read(text, start, size), start))
        assert ins[-1].address + ins[-1].size == end
        decoded[start] = {i.address: i for i in ins}
    return start, decoded[start]


def refs(targets):
    # Prefilter only 64-bit RIP-relative LEAs. Confirm instruction boundaries.
    pattern = re.compile(rb"[\x48\x4c]\x8d[\x05\x0d\x15\x1d\x25\x2d\x35\x3d]")
    for match in pattern.finditer(b, text["sh_offset"], text["sh_offset"] + text["sh_size"]):
        pos = match.start()
        va = pos + text["sh_addr"] - text["sh_offset"]
        dst = va + 7 + struct.unpack_from("<i", b, pos+3)[0]
        if dst in targets:
            start, ins = body(va)
            assert ins[va].mnemonic == "lea" and ins[va].size == 7
            yield start, va, dst, ins


def rip(i):
    return i.address + i.size + struct.unpack("<i", i.bytes[-4:])[0]


jobs = {}
totals = collections.Counter()
for start, va, loc, ins in refs(sites):
    branch, = [i for i in ins.values() if i.mnemonic in ("je", "jo") and i.op_str == hex(va)]
    assert branch.address < va and branch.address + branch.size in ins
    assert ins[va].op_str.startswith("rdi,")
    call = ins[va+7]
    assert call.mnemonic == "call" and bindings[rip(call)] == 0x1680c10
    check_site(read(text, va, 13), va, loc, 0x64df830)
    assert start not in jobs
    jobs[start] = (branch.address, va, loc)
    totals[loc] += 1
assert len(jobs) == 274
for loc, count in sorted(totals.items()):
    print(hex(loc), count, "jcc -> job.rs:119:46 -> unwrap_failed")
assert body(0x1680c10)[0] == 0x1680c10
edges = []
for start, va, job, ins in refs(jobs):
    seq = list(ins.values())
    k = list(ins).index(va)
    tail = seq[k+1:k+4]
    if tail[1].mnemonic == "call":
        tail = tail[:2]
    inject = (ins[va].op_str.startswith("rsi,") and tail[-1].mnemonic == "call"
              and tail[-1].op_str == "0x5bbfe20"
              and all(i.mnemonic in ("mov", "lea") and i.op_str.split(",")[0] in ("rdi", "rdx")
                      for i in tail[:-1]))
    edges.append((start, va, job, *jobs[job], tail[-1].address if inject else 0))
assert {r[2] for r in edges} == jobs.keys() and len(edges) == 357
injected = {row[2] for row in edges if row[-1]}
assert len(injected) == sum(bool(row[-1]) for row in edges) == 188
assert body(0x5bbfe20)[0] == 0x5bbfe20
print("producer FDEs", len({r[0] for r in edges}), "LEAs", len(edges), "jobs", len(jobs),
      "injector sites", len(injected))
tags = {}
overflow = []
controls = 0
for job, (branch, site, loc) in jobs.items():
    ins = decoded[job]
    seq = list(ins.values())
    if ins[branch].mnemonic == "jo":
        prev = seq[list(ins).index(branch)-1]
        assert (prev.mnemonic, prev.op_str) == ("neg", "rsi")
        overflow.append(job)
    tags[job] = 0
    for k, i in enumerate(seq):
        if i.mnemonic != "lea" or "rip" not in i.op_str:
            continue
        key = locations.get(rip(i))
        if not key or key[0] != b"src/registry.rs":
            continue
        assert key[1:] in ((521, 21), (546, 17)) and not tags[job]
        tags[job] = key[1]
        msg, _, length, panic = seq[k-1:k+3]
        assert msg.mnemonic == "lea" and msg.op_str.startswith("rdi,") and i.op_str.startswith("rdx,")
        assert read(ro, rip(msg), 54) == b"assertion failed: injected && !worker_thread.is_null()"
        assert (length.mnemonic, length.op_str) == ("mov", "esi, 0x36")
        assert panic.mnemonic == "call" and bindings[rip(panic)] == 0x1680e60
    assert bool(tags[job]) == (job in injected)
    # Exercise the comparison itself, without relying on the ELF digest gate.
    for offset in range(13):
        bad = bytearray(read(text, site, 13))
        bad[offset] ^= 1
        try:
            check_site(bad, site, loc, 0x64df830)
        except ValueError:
            controls += 1
        else:
            raise AssertionError("corrupt instruction accepted")
assert overflow == [0x565dd80, 0x56696e0]
assert collections.Counter(tags.values()) == {0: 86, 521: 94, 546: 94}
print("registry lines", sorted(collections.Counter(tags.values()).items()),
      "neg/jo", *map(hex, overflow), "corruptions rejected", controls)
print("caller lea job jcc site location injector_call_or_zero registry_line_decimal")
for row in edges:
    print(" ".join("%x" % v for v in row), tags[row[2]])

# Join one stack producer with both sides of its callback ABI.
assert (0x4f09cd0, 0x4f09d1f, 0x5669040, 0x5669062, 0x56690f0, 0x64ab630, 0x4f09d2e) in edges
for addr, expected in [
    (0x4f09d00, "mov qword ptr [rsp + 0xb8], rax"),
    (0x4f09d08, "mov qword ptr [rsp + 0xc0], r15"),
    (0x4f09d26, "lea rdx, [rsp + 0x18]"),
    (0x566904d, "mov rax, qword ptr [rdi + 0xa8]"),
    (0x5669054, "mov qword ptr [rdi + 0xa8], 0"),
    (0x566905f, "test rax, rax"),
    (0x5669068, "mov rbx, rdi"),
    (0x5669077, "je 0x56690c7"),
    (0x5669083, "mov rax, qword ptr [rax + 0x450]"),
    (0x5669099, "call 0x5641e30"),
    (0x566909e, "mov qword ptr [rbx], r12"),
    (0x56690ad, "mov rdi, qword ptr [rbx + 0xa0]"),
    (0x56690b4, "call 0x565be80"),
    (0x4f09d9c, "mov rdi, qword ptr [rsp + 0xb8]"),
    (0x4f09daa, "mov r14, qword ptr [rsp + 0x18]"),
]:
    op = body(addr)[1][addr]
    assert op.mnemonic + " " + op.op_str == expected
    print(hex(addr), op.bytes.hex(), expected)
for addr, dest in [(0x4f09da4, 0x5bc0b40), (0x4f09ded, 0x5bbebc0)]:
    call = body(addr)[1][addr]
    assert call.mnemonic == "call" and bindings[rip(call)] == dest and body(dest)[0] == dest
    print(hex(addr), "call via", hex(rip(call)), "RELATIVE", hex(dest))
