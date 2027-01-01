"""RE-007 #3916. Place the Rust rate symbol using references outside its FDE."""
import collections
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import capstone as cs
import elftools
from elftools.elf.elffile import ELFFile

from build import HERE, OLD, ORACLE, ROOT, check, extract, module, old, prepare, sha

NODE = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x4487FA0, 0x44881AD
QUOTE = "<resting_fee::quote::StakeTracker>::perp_quote"
HASH = "<indexmap::map::IndexMap<u64, resting_fee::AssetSetting>>::hash::<u64>"
LOOKUP = "<indexmap::map::core::IndexMapCore<u64, resting_fee::AssetSetting>>::get_index_of::<u64>"
FREE, PANIC = "_rjem_sdallocx", "core::panicking::panic_bounds_check"
LOCATION = "loc:" + old.REMAP + "/src/map.rs"
# Keyed by source symbol or merge-pool contents. Each site belongs to
# another FDE. The two same-size scalar pools and five Location copies
# cannot in general be selected by a search for their contents alone.
OUTSIDE = {
    QUOTE: (0x44859A0, 0x4485D69, "call", 4, 0x3C15BA0),
    HASH: (0x44859A0, 0x4485C88, "call", 4, 0x47172C0),
    LOOKUP: (0x44859A0, 0x4485CA0, "call", 4, 0x3ED2910),
    FREE: (0x44859A0, 0x4486761, "call", 9, 0x635DE30),
    PANIC: (0x44859A0, 0x448673B, "call", 9, 0x1680CBF),
    LOCATION: (0x44859A0, 0x448672B, "lea", 2, None),
    struct.pack("<d", 1.): (0x44859A0, 0x4485C4D, "movsd", 2, None),
    struct.pack("<d", 5.): (0x44859A0, 0x4485C6B, "movsd", 2, None),
    struct.pack("<d", 1e9): (0x4525F90, 0x452607A, "divsd", 2, None),
    struct.pack("<4I", 0x43300000, 0x45300000, 0, 0): (0x44889F0, 0x4488A7F, "punpckldq", 2, None),
    struct.pack("<2d", 2.**52, 2.**84): (0x44889F0, 0x4488A87, "subpd", 2, None),
}
SITES = {0x23F5460: (0x23F56E0, 0x23F57C5), 0x5911DD0: (0x591209B, 0x591217F),
         0x5912740: (0x5912A0B, 0x5912AEF)}
MD = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
MD.detail = True


def decode(data, start):
    rows = {i.address: i for i in MD.disasm(data, start)}
    check(sum(i.size for i in rows.values()) == len(data), "incomplete disassembly")
    return rows


def operand(i, kind):
    """Check the complete rel32 operand, then recover the effective VA."""
    tail = i.operands[-1]
    if kind == 4:
        check(i.bytes[0] == 0xE8 and i.imm_size == 4 and tail.type == cs.x86.X86_OP_IMM, "direct call")
        return i.imm_offset, tail.imm
    # Capstone 5 can report disp_size=2 on 66-prefixed SSE opcodes.
    # Require the actual four-byte ModRM 00/101 tail and signed displacement.
    check(i.disp_offset + 4 == i.size and i.bytes[i.disp_offset - 1] & 0xc7 == 5 and
          struct.unpack("<i", i.bytes[-4:])[0] == tail.mem.disp and
          tail.type == cs.x86.X86_OP_MEM and
          tail.mem.base == cs.x86.X86_REG_RIP and not tail.mem.index, "RIP operand")
    check((i.bytes[:2] == b"\xff\x15") == (kind == 9), "GOT call")
    return i.disp_offset, i.address + i.size + tail.mem.disp


class Image:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        rows = old.eh_frame_records(data)[1]
        self.fdes = {f["start"]: f for f in rows}
        check([f for f in rows if f["start"] < END and f["end"] > START] ==
              [self.fdes[START]] and self.fdes[START]["end"] == END, "unique extent")
        self.relative = {slot: add for slot, info, add in struct.iter_unpack(
            "<QQq", self.elf.get_section_by_name(".rela.dyn").data()) if info == 8}
        self.cache = {}

    def read(self, va, n):
        off, = self.elf.address_offsets(va, n)
        return self.data[off:off + n]

    def contains(self, section, va, n):
        sec = self.elf.get_section_by_name(section)
        check(0 <= va - sec["sh_addr"] <= sec["sh_size"] - n, section + " address")

    def outside(self, start, address):
        end = self.fdes[start]["end"]
        check((end <= START or start >= END) and start <= address < end, "outside reference")
        if start not in self.cache:
            self.cache[start] = decode(self.read(start, end - start), start)
        return self.cache[start][address]

    def callers(self):
        slots = [slot for slot, add in self.relative.items() if add == START]
        check(slots == [0x64E5B18], "rate GOT slot")
        self.contains(".got", slots[0], 8)
        result = []
        for start, pair in SITES.items():
            for address in pair:
                i = self.outside(start, address)
                check(i.mnemonic == "call" and operand(i, 9)[1] == slots[0], "caller")
                result.append(dict(fde=hex(start), site=hex(address), raw=i.bytes.hex()))
        return result

    def resolve(self, name, data, kind):
        key = data if name.startswith("data:") else name
        check(key in OUTSIDE, "unrecognized source referent")
        start, site, opcode, expected_kind, callee = OUTSIDE[key]
        i = self.outside(start, site)
        check(kind == expected_kind and i.mnemonic == opcode, "relocation kind or opcode")
        dst = operand(i, kind)[1]
        record = dict(source=name, owner=hex(start), site=hex(site), raw=i.bytes.hex(), va=hex(dst))
        if callee:
            if kind == 9:
                self.contains(".got", dst, 8)
            check(not data and (self.relative.get(dst) if kind == 9 else dst) == callee, "callee")
            record.update(callee=hex(callee), end=hex(self.fdes[callee]["end"]))
        elif key == LOCATION:
            self.contains(".data.rel.ro", dst, 24)
            path = name[4:].encode()
            check(data == struct.pack("<QII", len(path), 762, 26) == self.read(dst + 8, 16),
                  "Location length/line/column")
            address = self.relative[dst]
            self.contains(".rodata", address, len(path))
            check(self.read(address, len(path)) == path, "Location path")
            record.update(file_va=hex(address), bytes=data.hex())
        else:
            self.contains(".rodata", dst, len(data))
            check(name == f"data:.rodata.cst{len(data)}" and self.read(dst, len(data)) == data,
                  "constant")
            record.update(bytes=data.hex())
        return opcode, dst, record


def place(image, body, edges):
    """Ordinary x86-64 RELA arithmetic. No reads of the destination function."""
    check(len(body) == END - START and len(edges) == 13, "extent or relocation count")
    instructions = decode(body, START)
    fields = {}
    for i in instructions.values():
        rip = any(o.type == cs.x86.X86_OP_MEM and o.mem.base == cs.x86.X86_REG_RIP for o in i.operands)
        if rip or i.mnemonic == "call":
            kind = (9 if rip else 4) if i.mnemonic == "call" else 2
            off, linked = operand(i, kind)
            check(off + 4 == i.size and linked == i.address + i.size, "object field must be zero")
            fields[i.address - START + off] = (i.mnemonic, kind)
        if i.group(cs.CS_GRP_JUMP):
            check(i.operands[0].imm in instructions, "non-local jump")
    check(sorted(fields) == [e[0] for e in edges], "all and only relocation fields")
    placed = bytearray(body)
    records = []
    for off, kind, addend, symbol, data in edges:
        opcode, dest, record = image.resolve(symbol, data, kind)
        check((opcode, kind) == fields[off] and addend == -4, "operand type/addend")
        struct.pack_into("<i", placed, off, dest + addend - (START + off))
        records.append(dict(offset=off, width=4, kind=kind, addend=addend, **record))
    return bytes(placed), records


def entry(data, off):
    n, = struct.unpack_from("<I", data, off)
    return data[off:off + n + 4]


def place_frame(row, fde_va, cie_va, function):
    """zR, DW_EH_PE_pcrel | DW_EH_PE_sdata4 in both observed CIEs."""
    result = bytearray(row)
    struct.pack_into("<Ii", result, 4, fde_va + 4 - cie_va, function - (fde_va + 8))
    return bytes(result)


def unwind(binary, image):
    """Verify the source frame at its linked VAs, then place it at the target VAs."""
    elf = ELFFile(io.BytesIO(binary.read_bytes()))
    table = elf.get_section_by_name(".symtab")
    sym, = [s for s in table.iter_symbols() if s.name.endswith("resting_fee_rate")]
    check(sym["st_size"] == END - START, "linked extent")
    eh = elf.get_section_by_name(".eh_frame")
    raw = eh.data()
    offset, hits, cies = 0, [], {}
    while offset + 8 <= len(raw):
        row = entry(raw, offset)
        if len(row) == 4:
            break
        back, delta = struct.unpack_from("<Ii", row, 4)
        va = eh["sh_addr"] + offset
        if not back:
            cies[va] = row
        elif va + 8 + delta == sym["st_value"]:
            hits.append((va, va + 4 - back, row))
        offset += len(row)
    (source_va, cie_va, fde), = hits
    check(cie_va in cies, "linked FDE must refer to an actual CIE boundary")
    cie = cies[cie_va]
    check(cie[8:12] == b"\x01zR\0" and cie[15:17] == b"\x01\x1b", "CIE encoding")
    check(fde == place_frame(fde, source_va, cie_va, sym["st_value"]) and
          struct.unpack_from("<I", fde, 12)[0] == sym["st_size"], "linked FDE pointers/extent")
    print("linked frame", binary.parents[2].name, "FDE", hex(source_va), "CIE", hex(cie_va),
          "entry", hex(sym["st_value"]), fde.hex())
    rec = image.fdes[START]
    def read_at(va):
        return entry(image.data, next(image.elf.address_offsets(va)))
    tf, tc = read_at(rec["fde"]), read_at(rec["cie"])
    placed = place_frame(fde, rec["fde"], rec["cie"], START)
    check(cie == tc and placed == tf, "CIE or placed FDE")
    for field in ("frame", "cie", "entry"):
        a, b, c = rec["fde"], rec["cie"], START
        wrong = place_frame(fde, a + (field == "frame"), b + (field == "cie"), c + (field == "entry"))
        check(wrong != tf, "undetected shifted " + field)
    helpers = {}
    matches = [s for s in table.iter_symbols()
               if s["st_size"] and s["st_info"]["type"] == "STT_FUNC" and
               any(tag in s.name for tag in ("AssetSetting", "perp_quote", "panic_bounds_check", FREE))]
    demangled = old.demangle([s.name for s in matches])
    for name in (QUOTE, HASH, LOOKUP, FREE, PANIC):
        address = OUTSIDE[name][-1]
        source, = [s for s, found in zip(matches, demangled) if found == name]
        helpers[name] = [source["st_size"], image.fdes[address]["end"] - address]
    return dict(cie=cie.hex(), target_fde=tf.hex(), placed_fde=placed.hex(), fde_va=hex(rec["fde"]),
                fields=["u32@4 = fde + 4 - cie", "i32@8 = start - (fde + 8)"],
                cie_va=hex(rec["cie"]), helper_lengths_source_target=helpers)


def compare(body, edges, placed, captured):
    mask = {i for off, *_ in edges for i in range(off, off + 4)}
    check(len(mask) == 52 and len(body) == len(placed) == len(captured) == END - START, "extent")
    diff = [k for k, (a, b) in enumerate(zip(body, captured)) if a != b]
    check(set(diff) <= mask and placed == captured, "unmasked or placed difference")
    return diff


def controls(image, body, edges, placed, captured):
    passed = collections.Counter()

    def reject(label, fn):
        try:
            fn()
        except ValueError:
            passed[label] += 1
            return
        raise ValueError("accepted mutation " + label)

    def flip(data, offset):
        return data[:offset] + bytes([data[offset] ^ 1]) + data[offset + 1:]

    def test(candidate=body, fields=edges):
        result, _ = place(image, candidate, fields)
        compare(candidate, fields, result, captured)

    reject("short", lambda: test(body[:-1]))
    reject("preplaced", lambda: test(captured))
    reject("prior swapped pair", lambda: test((OLD / "body.bin").read_bytes()))
    for k in range(len(body)):
        reject("target byte", lambda: compare(body, edges, placed, flip(captured, k)))
    for k in (0, 0x5B, 0x5D, 0x5E, 0x65, 0x9A, 0xB5, 0xD0, 0xF8, 0x13A, 0x1D1, 0x208):
        reject("source instruction", lambda: test(flip(body, k)))
    for j, (off, kind, add, name, data) in enumerate(edges):
        def replace(*edge):
            test(fields=edges[:j] + [edge] + edges[j + 1:])

        reject("missing", lambda: test(fields=edges[:j] + edges[j + 1:]))
        reject("duplicate", lambda: test(fields=edges[:j] + [edges[(j + 1) % len(edges)]] + edges[j + 1:]))
        reject("offset", lambda: replace(off - 1, kind, add, name, data))
        reject("addend", lambda: replace(off, kind, add + 1, name, data))
        reject("type", lambda: replace(off, 2 if kind != 2 else 4, add, name, data))
        reject("nonzero placeholder", lambda: test(flip(body, off)))
        if data:
            for k in range(len(data)):
                reject("referent byte", lambda: replace(off, kind, add, name, flip(data, k)))
            if name == LOCATION:
                reject("location path", lambda: replace(off, kind, add, name + "x", data))
        else:
            other = next(symbol for _, ty, _, symbol, _ in edges if ty == kind and symbol != name)
            reject("different helper", lambda: replace(off, kind, add, other, data))
        if kind == 9 or name == LOCATION:
            slot = image.resolve(name, data, kind)[2]["va"]
            slot = int(slot, 16)
            image.relative[slot] ^= 8
            try:
                reject("dynamic referent", test)
            finally:
                image.relative[slot] ^= 8
    return dict(passed)


def replay(binaries):
    ref = module(ORACLE / "verify.py", "fee_fixture_source")
    baseline = json.loads((ORACLE / "records.json").read_text())
    cases = list(ref.cases())
    raw = "".join(f.line() + "\n" for f in cases).encode()
    expected = baseline["paths"][hex(START)]
    check(baseline["sha256"] == NODE and sha(raw) == baseline["inputs"], "input reference")
    check(len(cases) == expected["fixtures"] == 2309, "input count")
    for binary in binaries:
        result = subprocess.run([binary], input=raw, capture_output=True, check=True)
        check(sha(result.stdout) == expected["sha256"], "archived debit/rate digest")
        diagnostics = collections.Counter(result.stderr.decode().splitlines())
        check(all(line.startswith("volume overflow 0 at src/quote/") for line in diagnostics),
              "unrecognized diagnostic")
    lines = result.stdout.decode().splitlines()
    check(len(lines) == len(cases), "output count")
    checks = []
    for k, line in enumerate(lines):
        debit, bits = map(int, line.split())
        check(struct.pack("<d", float(debit) / 1e9) == struct.pack("<Q", bits), "u64 conversion")
        if k < 21:
            checks.append(dict(case=k, debit=debit, rate_bits=hex(bits)))
    mutations = baseline["mutations"]
    for row in mutations:
        check(lines[row["index"]] == row["before"] != row["after"], "reference mutant")
    return dict(count=len(lines), inputs=sha(raw), outputs=sha(result.stdout), examples=checks,
                extra_map_checks_per_run=2 * len(lines), prior_changed_outputs=len(mutations),
                diagnostics_per_run=dict(diagnostics))


def main():
    check(sys.argv[2:] in ([], ["--write"]), "usage: verify.py work/<build> [--write]")
    work = Path(sys.argv[1]).resolve()
    check(work.parent == ROOT / "work", "build directory")
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    check(sha(data) == NODE, "wrong ELF")
    print(HERE.name, "Linux x86-64 #115", NODE)
    print("Python", sys.version.split()[0], "pyelftools", elftools.__version__, "Capstone", cs.__version__)
    for cmd in (["rustc", "+1.95.0", "-Vv"], ["cargo", "+1.95.0", "-V"], ["c++filt", "--version"]):
        version = subprocess.check_output(cmd, text=True).strip()
        print(version if cmd[0] == "rustc" else version.splitlines()[0])
    with tempfile.TemporaryDirectory(dir=work) as tmp:
        inputs = prepare(Path(tmp))
    binaries = []
    for name in ("a", "b"):
        folder = work / name
        check(inputs == json.loads((folder / "inputs.json").read_text()), "outdated inputs")
        check(all(sha((folder / rel).read_bytes()) == digest for rel, digest in inputs.items()), "build drift")
        binary, candidate, fields = extract(folder)
        if binaries:
            check((body, edges) == (candidate, fields), "object or referent drift")
        body, edges = candidate, fields
        binaries.append(binary)

    # Conceal the entire target symbol before computing any addresses.
    elf = ELFFile(io.BytesIO(data))
    offset, = elf.address_offsets(START, END - START)
    blind = Image(data[:offset] + b"\xa5" * len(body) + data[offset + len(body):])
    placed, records = place(blind, body, edges)
    captured = data[offset:offset + END - START]
    diffs = compare(body, edges, placed, captured)
    callers = blind.callers()
    cfi = unwind(binaries[0], blind)
    check(cfi == unwind(binaries[1], blind), "linked unwind drift")
    prior = (OLD / "body.bin").read_bytes()
    prior_record = json.loads((OLD / "records.json").read_text())["functions"][0]
    check(sha(prior) == prior_record["source_sha256"] and len(prior) == len(body), "prior candidate")
    prior_mask = {i for edge in prior_record["relocations"] for i in range(edge["offset"], edge["offset"] + 4)}
    prior_diff = [i for i, (a, b) in enumerate(zip(prior, captured)) if i not in prior_mask and a != b]
    check(prior_diff == [91, 92, 93, 94, 99, 100, 101], "prior comparison")
    rejected = controls(blind, body, edges, placed, captured)
    fixtures = replay(binaries)
    print("prior differences outside fields", prior_diff)
    print("object", body.hex())
    print("target", captured.hex())
    print("placed", placed.hex())
    print("object differing offsets", diffs)
    print("both objects", sha(body), len(body) - len(diffs), "/525 raw, 473/473 outside 13 fields")
    for row in records:
        print(f'+{row["offset"]:#05x}', "type", row["kind"], row["source"], row["site"], "->", row["va"])
    print("blind placement", sha(placed), "525/525 raw, no mask")
    print("CIE and placed FDE exact, shifted frame, CIE and entry addresses rejected")
    print("helper lengths [rebuilt, target]", cfi["helper_lengths_source_target"])
    print("two release runs", fixtures["count"], "debit/rate rows each", fixtures["outputs"])
    print("additional map assertions per run", fixtures["extra_map_checks_per_run"])
    print("diagnostics per run", fixtures["diagnostics_per_run"])
    print("rejected", sum(rejected.values()), rejected)
    result = dict(target_sha256=NODE, component="risk", start=START, end=END, file_offset=hex(offset),
                  symbol=old.FUNCS[0]["symbol"], source_inputs=inputs, object_sha256=sha(body),
                  target_body_sha256=sha(captured), placed_sha256=sha(placed), length=len(body),
                  prior_non_relocation_differences=prior_diff, raw_equal=len(body) - len(diffs),
                  raw_differences=diffs, outside_equal=473, object_relocations=records, placed_equal=525,
                  placed_relocations=[], callers=callers, unwind=cfi, replay=fixtures, controls=rejected)
    for name, content in [("object.bin", body), ("placed.bin", placed),
                          ("records.json", (json.dumps(result, indent=2, sort_keys=True) + "\n").encode())]:
        if "--write" in sys.argv:
            (HERE / name).write_bytes(content)
        check((HERE / name).read_bytes() == content, "stale " + name)


if __name__ == "__main__":
    main()
