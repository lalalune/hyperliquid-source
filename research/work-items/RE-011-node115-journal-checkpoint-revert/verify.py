#!/usr/bin/env python3
"""RE-011 #3918: node #115 0x29710e0 is revm-context 41.0.0 JournalInner<JournalEntry>::checkpoint_revert.

Static only; the node is never executed and neither is the harness executable.

Default mode re-derives every claim from the pinned binary and the committed compiler capture
(object.json): the FDE extent, the relocation-qualified comparison, the six relocation destinations
(decoded from #115 and, where a compiled body exists, compared with it), corruption controls and the two
configuration controls. It checks records.json and bodies.bin byte for byte.

--rebuild builds harness/ twice, two configuration controls and two revm release controls with cargo +1.95.0
--offline --locked under work/ (post-ThinLTO objects via -Csave-temps on the final crate), requires the two
builds to agree and the capture to equal object.json. --write regenerates object.json (with --rebuild),
records.json, releases.json and bodies.bin.
"""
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

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare  # noqa: E402
from fde_extents import fde_extents  # noqa: E402

TARGET = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
RUSTC = "rustc 1.95.0 (59807616e 2026-04-14)"
BIN = "re11_journal_revert_115"
WORK = ROOT / "work/re11-journal-checkpoint-revert-115"
WINDOW_ID = "node115-evm-journal-checkpoint-revert-29710e0"
START, END = 0x29710E0, 0x29712BC
# Two more #115 copies of the same body: (start, end) -> (drain drop, Log drop) that each copy calls directly.
COPIES = {
    (0x4322F30, 0x432310C): (0x41CA020, 0x4355F10),
    (0x5463410, 0x54635EC): (0x5820920, 0x5632EE0),
}

# Function key -> fragment of its exact legacy-mangled symbol in the post-ThinLTO objects.
NEEDLES = {
    "checkpoint_revert": "JournalInner$LT$ENTRY$GT$17checkpoint_revert",
    "journal_entry_revert": "JournalEntryTr$GT$6revert",
    "drain_drop": "drop_in_place$LT$alloc..vec..drain..Drain$LT$revm_context_interface..journaled_state..entry"
                  "..JournalEntry$GT$$GT$",
    "log_drop": "drop_in_place$LT$alloy_primitives..log..Log$GT$",
    "panic_in_cleanup": "panic_in_cleanup",
}
# Relocation symbol of checkpoint_revert -> (how #115 reaches it, GOT/PLT slot, destination).
# Each row is decoded from the #115 field; nothing here is fed into the comparison.
EXPECTED = {
    "journal_entry_revert": ("got", 0x64E6D68, 0x5BE3400),
    "_rjem_sdallocx": ("got", 0x64DF4A0, 0x635DE30),
    "drain_drop": ("direct", None, 0x29E1C30),
    "_Unwind_Resume": ("plt", 0x64EE178, 0x63F0A50),
    "log_drop": ("direct", None, 0x29ED2B0),
    "panic_in_cleanup": ("got", 0x64DF4C0, 0x1680CAB),
}
# psABI x86-64 TLS local-dynamic -> local-exec rewrite of "lea rdi,[rip+x@tlsld]; call __tls_get_addr":
# data16 data16 data16 mov rax, qword ptr fs:[0] (12 bytes from the TLSLD field - 3).
LD_LE = bytes.fromhex("666666" "64488b0425" "00000000")
# Release controls: the revm releases on either side of 41.0.0 whose sources the offline Cargo cache holds.
# Each changes only the harness's revm-context pin; cargo update --precise then moves the revm crates that
# revm-context pins. The six versions are the ones each revm release pins in its own Cargo.toml.
RELEASES = {
    "revm_40_0_3": ("18.0.3", {"revm-bytecode": "11.0.1", "revm-context": "18.0.3", "revm-context-interface": "19.0.3",
                               "revm-database-interface": "12.1.1", "revm-primitives": "24.0.1",
                               "revm-state": "12.0.1"}),
    "revm_43_0_3": ("43.0.3", {"revm-bytecode": "43.0.0", "revm-context": "43.0.3", "revm-context-interface": "43.0.2",
                               "revm-database-interface": "43.0.1", "revm-primitives": "43.0.0",
                               "revm-state": "43.0.1"}),
}
RELEASE_FUNCTIONS = (("checkpoint_revert", START), ("journal_entry_revert", 0x5BE3400), ("drain_drop", 0x29E1C30))
# revm 40.0.3: the three JournalInner field reads of checkpoint_revert that differ (offset, 40.0.3, #115).
FIELD_READS_40 = [
    ("0x17", "movzx eax, byte ptr [rdi + 0x12e]", "movzx eax, byte ptr [rdi + 0x126]"),
    ("0x22", "mov rax, qword ptr [rdi + 0x120]", "mov rax, qword ptr [rdi + 0x118]"),
    ("0x35", "mov qword ptr [rdi + 0x120], rax", "mov qword ptr [rdi + 0x118], rax"),
]


def require(ok, message):
    if not ok:
        raise SystemExit("FAIL: " + message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def bare(fields):
    return [{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in fields]


# ---------------------------------------------------------------- compiler capture

def functions(paths, needle):
    rows = []
    for path in sorted(paths):
        raw = path.read_bytes()
        if raw[:4] != b"\x7fELF" or needle.encode() not in raw:
            continue
        elf = ELFFile(io.BytesIO(raw))
        require(elf["e_type"] == "ET_REL" and elf["e_machine"] == "EM_X86_64", "unexpected object " + path.name)
        sections = list(elf.iter_sections())
        symtab = elf.get_section_by_name(".symtab")
        relas = {s["sh_info"]: s for s in sections if s["sh_type"] == "SHT_RELA"}
        for symbol in symtab.iter_symbols():
            if needle not in symbol.name or symbol["st_info"]["type"] != "STT_FUNC" or not symbol["st_size"]:
                continue
            lo, size = symbol["st_value"], symbol["st_size"]
            code = sections[symbol["st_shndx"]].data()[lo:lo + size]
            fields = []
            if symbol["st_shndx"] in relas:
                for rel in relas[symbol["st_shndx"]].iter_relocations():
                    if lo <= rel["r_offset"] < lo + size:
                        ref = symtab.get_symbol(rel["r_info_sym"])
                        name = ref.name or sections[ref["st_shndx"]].name
                        offset = rel["r_offset"] - lo
                        require(code[offset:offset + 4] == bytes(4), "nonzero relocation field")
                        fields.append(dict(offset=offset, width=4, kind=rel["r_info_type"], addend=rel["r_addend"],
                                           symbol=name))
            fields.sort(key=lambda f: f["offset"])
            rows.append(dict(symbol=symbol.name, hex=code.hex(), relocations=fields))
    require(rows, "no compiled function for " + needle)
    first = rows[0]
    require(all(r["hex"] == first["hex"] and bare(r["relocations"]) == bare(first["relocations"]) for r in rows),
            "different compiled copies for " + needle)
    return dict(first, copies=len(rows))


def lock_versions(path):
    """Package name -> sorted versions of every [[package]] entry of a Cargo.lock."""
    rows, name = {}, None
    for line in Path(path).read_text().splitlines():
        if line.startswith("name = "):
            name = line.split('"')[1]
        elif line.startswith("version = ") and name:
            rows.setdefault(name, []).append(line.split('"')[1])
            name = None
    return {k: sorted(v) for k, v in rows.items()}


def lock_changes(base, new):
    a, b = lock_versions(base), lock_versions(new)
    return {k: [a.get(k, []), b.get(k, [])] for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)}


def cargo_build(harness, target_dir):
    env = dict(os.environ, CARGO_TARGET_DIR=str(target_dir))
    env.pop("RUSTFLAGS", None)
    subprocess.run(["cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked", "--quiet", "--bin", BIN,
                    "--manifest-path", str(harness / "Cargo.toml"), "--", "-Csave-temps"], check=True, env=env)
    return sorted((target_dir / "release/deps").glob(BIN + "-*.o"))


def rebuild(keep):
    require(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip() == RUSTC, "rustc 1.95.0 required")
    if WORK.exists():
        shutil.rmtree(WORK)
    WORK.mkdir(parents=True)
    captures = []
    for tag in ("a", "b"):
        objects = cargo_build(HERE / "harness", WORK / tag)
        captures.append({key: functions(objects, needle) for key, needle in NEEDLES.items()})
    require(captures[0] == captures[1], "two clean builds differ")
    controls = {}
    # Control 1: the default system allocator instead of the tikv-jemallocator global allocator.
    sysalloc = WORK / "harness-system-allocator"
    shutil.copytree(HERE / "harness", sysalloc)
    main = (sysalloc / "src/main.rs").read_text()
    drop = "#[global_allocator]\nstatic GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;\n\n"
    require(main.count(drop) == 1, "global allocator lines not found")
    (sysalloc / "src/main.rs").write_text(main.replace(drop, "use tikv_jemallocator as _;\n\n"))
    controls["system_allocator"] = functions(cargo_build(sysalloc, WORK / "ctl-system-allocator"),
                                             NEEDLES["checkpoint_revert"])
    # Control 2: bytes 1.12.2 (the Wave 6 lock's version) instead of bytes 1.11.1.
    newer = WORK / "harness-bytes-1.12.2"
    shutil.copytree(HERE / "harness", newer)
    toml = (newer / "Cargo.toml").read_text()
    require(toml.count('bytes = "=1.11.1"') == 1, "bytes pin not found")
    (newer / "Cargo.toml").write_text(toml.replace('bytes = "=1.11.1"', 'bytes = "=1.12.2"'))
    subprocess.run(["cargo", "+1.95.0", "update", "--offline", "--quiet", "-p", "bytes", "--precise", "1.12.2",
                    "--manifest-path", str(newer / "Cargo.toml")], check=True)
    controls["bytes_1_12_2"] = functions(cargo_build(newer, WORK / "ctl-bytes-1.12.2"), NEEDLES["checkpoint_revert"])
    # Controls 3 and 4: revm 40.0.3 and 43.0.3 in place of 41.0.0, everything else as locked.
    releases = {}
    for name, (context, _) in RELEASES.items():
        tree = WORK / ("harness-" + name)
        shutil.copytree(HERE / "harness", tree)
        toml = (tree / "Cargo.toml").read_text()
        pin = 'revm-context = { version = "=41.0.0"'
        require(toml.count(pin) == 1, "revm-context pin not found")
        (tree / "Cargo.toml").write_text(toml.replace(pin, 'revm-context = { version = "=%s"' % context))
        subprocess.run(["cargo", "+1.95.0", "update", "--offline", "--quiet", "-p", "revm-context", "--precise", context,
                        "--manifest-path", str(tree / "Cargo.toml")], check=True)
        objects = cargo_build(tree, WORK / ("ctl-" + name))
        releases[name] = dict(lock_changes=lock_changes(HERE / "harness/Cargo.lock", tree / "Cargo.lock"),
                              functions={key: functions(objects, NEEDLES[key]) for key, _ in RELEASE_FUNCTIONS})
    if not keep:
        for name in ("a", "b", "ctl-system-allocator", "ctl-bytes-1.12.2") + tuple("ctl-" + n for n in RELEASES):
            shutil.rmtree(WORK / name)
    inputs = {name: sha((HERE / "harness" / name).read_bytes()) for name in ("Cargo.toml", "Cargo.lock", "src/main.rs")}
    return dict(rustc=RUSTC, harness_sha256=inputs, functions=captures[0], controls=controls,
                release_controls=releases, two_builds_identical=True)


# ---------------------------------------------------------------- target side

class Target:
    def __init__(self):
        self.raw = TARGET.read_bytes()
        require(sha(self.raw) == TARGET_SHA, "target digest differs")
        elf = ELFFile(io.BytesIO(self.raw))
        self.sections = {s.name: s for s in elf.iter_sections()}
        self.relative, self.imports = {}, {}
        dynsym = self.sections[".dynsym"]
        for name in (".rela.dyn", ".rela.plt"):
            for rel in self.sections[name].iter_relocations():
                if rel["r_info_type"] == 8:
                    self.relative[rel["r_offset"]] = rel["r_addend"]
                elif rel["r_info_type"] in (6, 7):
                    self.imports[rel["r_offset"]] = (rel["r_info_type"], dynsym.get_symbol(rel["r_info_sym"]).name)
        _, ordered, _ = fde_extents(self.raw)
        self.frames = {}
        for fde in ordered:
            self.frames.setdefault(fde["start"], set()).add(fde["end"])

    def read(self, section, va, n):
        s = self.sections[section]
        require(s["sh_addr"] <= va and va + n <= s["sh_addr"] + s["sh_size"], "read outside " + section)
        off = s["sh_offset"] + va - s["sh_addr"]
        return self.raw[off:off + n]

    def fde(self, va):
        ends = self.frames.get(va, set())
        require(len(ends) == 1, "no unique FDE at %#x" % va)
        return next(iter(ends))

    def body(self, va):
        return self.read(".text", va, self.fde(va) - va)


def decode(target, start, native, field):
    """Destination of one PC-relative field as #115 resolves it."""
    place = start + field["offset"]
    value = struct.unpack_from("<i", native, field["offset"])[0]
    dest = place + value - field["addend"]
    row = dict(offset=field["offset"], kind=field["kind"], symbol=field["symbol"], field_value=value)
    if field["kind"] == 9:
        require(target.sections[".got"]["sh_addr"] <= dest < target.sections[".got"]["sh_addr"] + target.sections[".got"]["sh_size"],
                "GOTPCREL field does not name .got")
        row.update(via="got", slot=dest)
        if dest in target.relative:
            row["destination"] = target.relative[dest]
        else:
            row["import"] = target.imports[dest][1]
    else:
        plt = target.sections[".plt"]
        if plt["sh_addr"] <= dest < plt["sh_addr"] + plt["sh_size"]:
            stub = target.read(".plt", dest, 6)
            require(stub[:2] == b"\xff\x25", "PLT entry is not jmp [rip+slot]")
            slot = dest + 6 + struct.unpack_from("<i", stub, 2)[0]
            kind, name = target.imports[slot]
            row.update(via="plt", stub=dest, slot=slot, import_=name, import_kind=kind)
        else:
            row.update(via="direct", destination=dest)
    return row


def key_of(symbol):
    for key, needle in NEEDLES.items():
        if needle in symbol:
            return key
    return symbol


def tls_ld_le(code, native, fields):
    """Offsets rewritten by the exact psABI LD->LE relaxation, checked for every TLSLD field."""
    plt = {f["offset"]: f for f in fields if f["kind"] == 4}
    rewritten, sites = set(), []
    for f in fields:
        if f["kind"] != 20:
            continue
        o = f["offset"]
        require(code[o - 3:o] == b"\x48\x8d\x3d" and code[o + 4] == 0xE8, "TLSLD site is not lea rdi; call")
        require(plt.get(o + 5, {}).get("symbol") == "__tls_get_addr", "TLSLD call is not __tls_get_addr")
        require(native[o - 3:o + 9] == LD_LE, "target bytes are not the LD->LE rewrite")
        rewritten |= set(range(o - 3, o + 9))
        sites.append(o)
    return rewritten, sites


def compare_tls(code, native, fields):
    require(len(code) == len(native), "unequal extents")
    rewritten, sites = tls_ld_le(code, native, fields)
    masked = set(rewritten)
    for f in fields:
        masked |= set(range(f["offset"], f["offset"] + 4))
    differences = [i for i in range(len(code)) if code[i] != native[i]]
    dtpoff = sorted({struct.unpack_from("<i", native, f["offset"])[0] for f in fields if f["kind"] == 21})
    return dict(bytes=len(code), raw_equal_bytes=len(code) - len(differences), masked_bytes=len(masked),
                tlsld_sites=sites, ld_le_rewritten_bytes=len(rewritten),
                local_exec_offsets=dtpoff, kinds=sorted({f["kind"] for f in fields}),
                unmasked_difference_offsets=[i for i in differences if i not in masked])


def corruption(code, fields, start, native, target):
    """Single-bit flips of every non-relocation byte, field omissions and +-1..16 shifts must all fail."""
    masked = {j for f in fields for j in range(f["offset"], f["offset"] + 4)}
    flips = 0
    for i in range(len(code)):
        if i in masked:
            continue
        changed = bytearray(code)
        changed[i] ^= 1
        require(not compare(bytes(changed), native, bare(fields))["relocation_qualified"], "flip %d accepted" % i)
        flips += 1
    for i in range(len(fields)):
        require(not compare(code, native, bare(fields[:i] + fields[i + 1:]))["relocation_qualified"], "omission accepted")
    shifts = 0
    for k in range(-16, 17):
        if k:
            other = target.read(".text", start + k, len(code))
            require(not compare(code, other, bare(fields))["relocation_qualified"], "shift %d accepted" % k)
            shifts += 1
    return dict(byte_flips_rejected=flips, field_omissions_rejected=len(fields), shifts_rejected=shifts)


def copy_checks(target, fns, code, fields, symbol):
    """The two other copies: extent, comparison, six destinations, the two CGU-local drop bodies, controls."""
    records, details = [], {}
    for (start, end), (drain, log) in COPIES.items():
        require(target.fde(start) == end and end - start == len(code), "FDE extent of %#x differs" % start)
        native = target.body(start)
        result = compare(code, native, bare(fields))
        require(result["relocation_qualified"] and not result["raw_equal"], "%#x not relocation-qualified" % start)
        rows, mapping = [], {}
        for f in fields:
            row = decode(target, start, native, f)
            key = key_of(f["symbol"])
            how, slot, dest = EXPECTED[key]
            dest = {"drain_drop": drain, "log_drop": log}.get(key, dest)
            require(row["via"] == how, "%#x: %s reached differently" % (start, key))
            if how == "got":
                require(row["slot"] == slot and row.get("destination") == dest, "%#x: %s GOT destination differs" % (start, key))
            elif how == "plt":
                require(row["slot"] == slot and row["stub"] == dest and row["import_"] == key, "%#x: %s PLT differs" % (start, key))
            else:
                require(row["destination"] == dest, "%#x: %s destination differs" % (start, key))
            row["function"] = key
            mapping.setdefault(f["symbol"], set()).add(row.get("destination", row.get("stub")))
            rows.append(row)
        require(all(len(v) == 1 for v in mapping.values()) and len(mapping) == 6
                and len({next(iter(v)) for v in mapping.values()}) == 6, "%#x: map is not one-to-one" % start)
        bodies = {}
        for key, addr in (("drain_drop", drain), ("log_drop", log)):
            c, d = bytes.fromhex(fns[key]["hex"]), target.body(addr)
            cmp_ = compare(c, d, bare(fns[key]["relocations"]))
            require(cmp_["relocation_qualified"], "%#x: %s destination body differs" % (start, key))
            bodies[key] = dict(start=addr, end=target.fde(addr), symbol=fns[key]["symbol"], comparison=cmp_)
        records.append(dict(id="node115-evm-journal-checkpoint-revert-%x" % start, start=start, end=end,
                            source_offset=0, source_body_sha256=sha(code), target_body_sha256=sha(native),
                            symbol=symbol, relocations=bare(fields), comparison=result))
        details["%#x" % start] = dict(destinations=sorted(rows, key=lambda r: r["offset"]), destination_bodies=bodies,
                                      corruption_controls=corruption(code, fields, start, native, target))
    return records, details


def analyse(capture):
    target = Target()
    fns = capture["functions"]
    main = fns["checkpoint_revert"]
    code = bytes.fromhex(main["hex"])
    fields = main["relocations"]
    require(target.fde(START) == END, "FDE extent of 0x29710e0 differs")
    native = target.body(START)
    require(len(code) == len(native) == END - START == 476, "length differs")
    require({f["kind"] for f in fields} <= {4, 9}, "unexpected relocation kinds")
    result = compare(code, native, bare(fields))
    require(result["relocation_qualified"] and not result["raw_equal"], "not relocation-qualified")

    # Relocation destinations, decoded from #115 only.
    destinations, mapping = [], {}
    for f in fields:
        row = decode(target, START, native, f)
        key = key_of(f["symbol"])
        how, slot, dest = EXPECTED[key]
        require(row["via"] == how, "%s reached differently" % key)
        if how == "got":
            require(row["slot"] == slot and row.get("destination") == dest, "%s GOT destination differs" % key)
        elif how == "plt":
            require(row["slot"] == slot and row["stub"] == dest and row["import_"] == key, "%s PLT import differs" % key)
        else:
            require(row["destination"] == dest, "%s destination differs" % key)
        row["function"] = key
        mapping.setdefault(f["symbol"], set()).add(row.get("destination", row.get("stub")))
        destinations.append(row)
    one_each = all(len(v) == 1 for v in mapping.values())
    distinct = len({next(iter(v)) for v in mapping.values()}) == len(mapping)
    require(one_each and distinct and len(mapping) == 6, "symbol/destination map is not one-to-one")

    # Destination bodies that the same link compiled.
    bodies = {}
    for key, addr in (("drain_drop", 0x29E1C30), ("log_drop", 0x29ED2B0), ("panic_in_cleanup", 0x1680CAB)):
        c, d = bytes.fromhex(fns[key]["hex"]), target.body(addr)
        cmp_ = compare(c, d, bare(fns[key]["relocations"]))
        require(cmp_["relocation_qualified"], key + " destination body differs")
        bodies[key] = dict(start=addr, end=target.fde(addr), symbol=fns[key]["symbol"],
                           relocations=bare(fns[key]["relocations"]), comparison=cmp_)
    revert = bytes.fromhex(fns["journal_entry_revert"]["hex"])
    tls = compare_tls(revert, target.body(0x5BE3400), fns["journal_entry_revert"]["relocations"])
    require(tls["bytes"] == 1865 and not tls["unmasked_difference_offsets"] and len(tls["local_exec_offsets"]) == 1,
            "JournalEntry::revert destination differs outside fields and the LD->LE rewrite")
    bodies["journal_entry_revert"] = dict(start=0x5BE3400, end=target.fde(0x5BE3400),
                                          symbol=fns["journal_entry_revert"]["symbol"], comparison=tls,
                                          note="byte_progress.compare does not accept TLSLD/DTPOFF32 fields; "
                                               "compared here with an exact LD->LE rewrite check")
    # The sized free of each truncated Log's topic buffer: sdallocx(ptr, cap * 32, flags 0), r13 = GOT 0x64df4a0.
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    site = [(i.address, i.mnemonic, i.op_str) for i in md.disasm(native[0x184:0x199], START + 0x184)]
    require([(m, o) for _, m, o in site] == [
        ("mov", "rsi, qword ptr [r15]"), ("test", "rsi, rsi"), ("je", "0x2971240"),
        ("mov", "rdi, qword ptr [r15 + 8]"), ("shl", "rsi, 5"), ("xor", "edx, edx"), ("call", "r13")],
        "sized dealloc call site differs")
    load = next(md.disasm(native[0x14B:0x152], START + 0x14B))
    require((load.mnemonic, load.op_str.split(" + ")[0]) == ("mov", "r13, qword ptr [rip"), "r13 is not loaded from the GOT")
    sd = target.body(0x635DE30)
    bodies["_rjem_sdallocx"] = dict(start=0x635DE30, end=target.fde(0x635DE30), compared=False,
                                    call_site=["%#x %s %s" % s for s in site], target_body_sha256=sha(sd),
                                    note="local gcc 13.3.0 build of tikv-jemalloc-sys 0.6.1 _rjem_sdallocx is 152 "
                                         "bytes against 165; body not compared")

    # Corruption controls on the registered comparison.
    corruption_controls = corruption(code, fields, START, native, target)
    # The two other copies of the body, each with its own CGU-local drop helpers.
    copy_records, copies = copy_checks(target, fns, code, fields, main["symbol"])

    # Configuration controls: what the #115 bytes rule out.
    controls = {}
    for name, item in capture["controls"].items():
        c = bytes.fromhex(item["hex"])
        row = dict(symbol=item["symbol"], length=len(c))
        if len(c) == len(native):
            cmp_ = compare(c, native, bare(item["relocations"]))
            row.update(relocation_qualified=cmp_["relocation_qualified"],
                       non_relocation_difference_offsets=cmp_["non_relocation_difference_offsets"])
            require(not cmp_["relocation_qualified"], name + " control matches")
        controls[name] = row

    releases = release_controls(target, capture, md)

    record = dict(id=WINDOW_ID, start=START, end=END, source_offset=0, source_body_sha256=sha(code),
                  target_body_sha256=sha(native), symbol=main["symbol"], relocations=bare(fields), comparison=result)
    return releases, dict(
        target=dict(path="artifacts/node/115/hl-node", sha256=TARGET_SHA, fde=[START, END]),
        harness=dict(rustc=capture["rustc"], sha256=capture["harness_sha256"],
                     two_builds_identical=capture["two_builds_identical"]),
        records=[record] + copy_records,
        destinations=sorted(destinations, key=lambda r: r["offset"]),
        symbol_destination_one_to_one=True,
        destination_bodies=bodies,
        corruption_controls=corruption_controls,
        copies=copies,
        configuration_controls=controls,
    ), code


def release_controls(target, capture, md):
    """revm 40.0.3 and 43.0.3 builds of the three journal functions, each compared with its #115 FDE."""
    out = dict(target_sha256=TARGET_SHA, harness_revm="41.0.0", releases={})
    for name, (_, pins) in RELEASES.items():
        item = capture["release_controls"][name]
        changes = item["lock_changes"]
        for crate, version in pins.items():
            require(changes.get(crate) == [["41.0.0"], [version]], "%s does not move %s to %s" % (name, crate, version))
        row = dict(lock_changes=changes, functions={})
        for key, addr in RELEASE_FUNCTIONS:
            fn = item["functions"][key]
            c, n = bytes.fromhex(fn["hex"]), target.body(addr)
            r = dict(symbol=fn["symbol"], length=len(c), target_start=addr, target_length=len(n),
                     relocation_kinds=sorted({f["kind"] for f in fn["relocations"]}))
            same = False
            if len(c) == len(n):
                if set(r["relocation_kinds"]) & {20, 21}:
                    t = compare_tls(c, n, fn["relocations"])
                    r["unmasked_difference_offsets"] = t["unmasked_difference_offsets"]
                    same = not t["unmasked_difference_offsets"]
                else:
                    cmp_ = compare(c, n, bare(fn["relocations"]))
                    r["non_relocation_difference_offsets"] = cmp_["non_relocation_difference_offsets"]
                    same = cmp_["relocation_qualified"]
            r["reproduces_target"] = same
            row["functions"][key] = r
        # Neither release reproduces the two journal bodies that the 41.0.0 harness reproduces.
        require(not row["functions"]["checkpoint_revert"]["reproduces_target"], name + " checkpoint_revert matches")
        require(not row["functions"]["journal_entry_revert"]["reproduces_target"], name + " JournalEntry::revert matches")
        out["releases"][name] = row
    old = out["releases"]["revm_40_0_3"]["functions"]
    require(old["checkpoint_revert"]["length"] == 476 and old["checkpoint_revert"]["non_relocation_difference_offsets"]
            == [0x1A, 0x25, 0x38], "revm 40.0.3 checkpoint_revert differences moved")
    c = bytes.fromhex(capture["release_controls"]["revm_40_0_3"]["functions"]["checkpoint_revert"]["hex"])
    native = target.body(START)
    reads = []
    for at, _, _ in FIELD_READS_40:
        a = next(md.disasm(c[int(at, 16):int(at, 16) + 15], 0))
        b = next(md.disasm(native[int(at, 16):int(at, 16) + 15], 0))
        reads.append((at, a.mnemonic + " " + a.op_str, b.mnemonic + " " + b.op_str))
    require(reads == FIELD_READS_40, "revm 40.0.3 field reads differ from the recorded ones")
    out["releases"]["revm_40_0_3"]["checkpoint_revert_field_reads"] = [list(r) for r in reads]
    lengths = {name: [row["functions"][key]["length"] for key, _ in RELEASE_FUNCTIONS]
               for name, row in out["releases"].items()}
    require(lengths == {"revm_40_0_3": [476, 1472, 94], "revm_43_0_3": [508, 1917, 316]}, "release lengths moved")
    return out


def dump(value):
    return (json.dumps(value, indent=1, sort_keys=True) + "\n").encode()


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--rebuild", action="store_true")
    ap.add_argument("--write", action="store_true")
    ap.add_argument("--keep", action="store_true", help="keep the cargo target directories")
    args = ap.parse_args()
    if args.rebuild:
        capture = rebuild(args.keep)
        if args.write:
            (HERE / "object.json").write_bytes(dump(capture))
        require(dump(capture) == (HERE / "object.json").read_bytes(), "rebuilt capture differs from object.json")
        print("rebuild: two clean builds identical; capture equals object.json")
    capture = json.loads((HERE / "object.json").read_text())
    for name, digest in capture["harness_sha256"].items():
        require(sha((HERE / "harness" / name).read_bytes()) == digest, "harness file changed: " + name)
    releases, records, body = analyse(capture)
    if args.write:
        (HERE / "records.json").write_bytes(dump(records))
        (HERE / "releases.json").write_bytes(dump(releases))
        (HERE / "bodies.bin").write_bytes(body)
    require((HERE / "records.json").read_bytes() == dump(records), "records.json differs")
    require((HERE / "releases.json").read_bytes() == dump(releases), "releases.json differs")
    require((HERE / "bodies.bin").read_bytes() == body, "bodies.bin differs")
    r = records["records"][0]["comparison"]
    print("0x29710e0..0x29712bc checkpoint_revert: %d bytes, %d raw-equal, %d relocation bytes, relocation-qualified %s"
          % (r["bytes"], r["raw_equal_bytes"], r["relocation_bytes"], r["relocation_qualified"]))
    for d in records["destinations"]:
        print("  +%#x kind %d %-20s via %-6s -> %s" % (d["offset"], d["kind"], d["function"], d["via"],
              hex(d["destination"]) if "destination" in d else "%s (PLT %#x)" % (d["import_"], d["stub"])))
    for key, b in records["destination_bodies"].items():
        c = b.get("comparison")
        print("  destination %-20s %#x: %s" % (key, b["start"], "not compared" if c is None else
              "raw %d/%d, unmasked differences %s" % (c["raw_equal_bytes"], c["bytes"],
              c.get("non_relocation_difference_offsets", c.get("unmasked_difference_offsets")))))
    cc = records["corruption_controls"]
    print("controls: %d byte flips, %d field omissions, %d shifts rejected" % (
        cc["byte_flips_rejected"], cc["field_omissions_rejected"], cc["shifts_rejected"]))
    for rec in records["records"][1:]:
        r, detail = rec["comparison"], records["copies"]["%#x" % rec["start"]]
        print("%#x..%#x copy: %d bytes, %d raw-equal, %d relocation bytes, relocation-qualified %s" % (
            rec["start"], rec["end"], r["bytes"], r["raw_equal_bytes"], r["relocation_bytes"], r["relocation_qualified"]))
        print("  destinations: " + ", ".join("%s %#x" % (d["function"], d.get("destination", d.get("stub")))
                                            for d in detail["destinations"]))
        for key, b in detail["destination_bodies"].items():
            c = b["comparison"]
            print("  destination %-10s %#x: raw %d/%d, relocation-qualified %s" % (
                key, b["start"], c["raw_equal_bytes"], c["bytes"], c["relocation_qualified"]))
        cc = detail["corruption_controls"]
        print("  controls: %d byte flips, %d field omissions, %d shifts rejected" % (
            cc["byte_flips_rejected"], cc["field_omissions_rejected"], cc["shifts_rejected"]))
    for name, c in records["configuration_controls"].items():
        print("configuration control %s: length %d, %s" % (name, c["length"], c.get("non_relocation_difference_offsets", "length differs")))
    for name, row in releases["releases"].items():
        moved = ", ".join("%s %s" % (k, v[1][0]) for k, v in row["lock_changes"].items() if k.startswith("revm-"))
        print("release control %s (%s; %d lock entries change)" % (name, moved, len(row["lock_changes"])))
        for key, r in row["functions"].items():
            diff = r.get("non_relocation_difference_offsets", r.get("unmasked_difference_offsets"))
            print("  %-20s %#x: length %d of %d, %s" % (key, r["target_start"], r["length"], r["target_length"],
                  "reproduces #115" if r["reproduces_target"] else
                  "length differs" if diff is None else "differs at %s" % diff))
        for at, ours, theirs in row.get("checkpoint_revert_field_reads", []):
            print("  checkpoint_revert +%s: %s (#115: %s)" % (at, ours, theirs))
    print("records.json", sha((HERE / "records.json").read_bytes()))
    print("releases.json", sha((HERE / "releases.json").read_bytes()))
    print("bodies.bin", sha(body))


if __name__ == "__main__":
    main()
