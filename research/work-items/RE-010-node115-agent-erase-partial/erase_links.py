"""Shared static ELF checks for the two independent #3914 erase builds."""
import json
import struct
import subprocess

from byte_progress import compare, digest, require
require = (lambda ok, message, _r=require: _r(bool(ok), message))  # noqa: E731; byte_progress.require takes an exact bool since bad2042874
from elf_index import sections

# Immutable evidence. The original linked ELFs were not published.
ARCHIVES = {
    "partial": ("f1a48ba3211ab83178cf0c8088b21745761093078a78f881925e3d83c9b198d3",
                "a74db2399b60e6ef0bc0b5f64f35ffca0adb1523f2dedac7373d9d4a16a2e476"),
    "identity": ("de3a9b33fcae79dae8d0f8d6f6999fb1081789bfdb439e38c28986f6f3e51413",
                 "1db2cb1dbc6c6d26658b9f54962e534121c8b909f724985ba288e4df6fa8b519"),
}
IMPORTS = {0x174: "bcmp", 0x1f0: "memmove", 0x4cf: "_Unwind_Resume"}
CONSTANTS = {0x267: struct.pack("<d", 6.0), 0x383: bytes.fromhex("ded6ff7f7f510100ffc99a3b")}
LOCATIONS = {0x47c, 0x48c, 0x499}


def table(data, secs, name):
    section, = [s for s in secs if s["name"] == name]
    return memoryview(data)[section["offset"]:section["offset"] + section["size"]]


def read(data, secs, va, size):
    section, = [s for s in secs if s["address"] and s["type"] != 8
                and s["address"] <= va and va + size <= s["address"] + s["size"]]
    start = section["offset"] + va - section["address"]
    return data[start:start + size]


def symtab(data, secs, table_name, strings):
    names = bytes(table(data, secs, strings))
    return [(names[n:names.index(0, n)].decode(), info & 15, section, value, size)
            for n, info, _, section, value, size in
            struct.iter_unpack("<IBBHQQ", table(data, secs, table_name))]


def unwind(data, secs, stub):
    # A pointer anywhere in .plt is insufficient. Follow the jump to its import.
    instruction = read(data, secs, stub, 6)
    require(instruction[:2] == b"\xff\x25", "PLT jump opcode")
    slot = stub + 6 + struct.unpack_from("<i", instruction, 2)[0]
    entries = [(info, add) for addr, info, add in struct.iter_unpack(
        "<QQq", table(data, secs, ".rela.plt")) if addr == slot]
    require(len(entries) == 1, "missing PLT slot")
    info, add = entries[0]
    names = symtab(data, secs, ".dynsym", ".dynstr")
    require(info & 0xffffffff == 7 and add == 0 and names[info >> 32][0] == "_Unwind_Resume",
            "wrong unwind import")
    return slot


def destinations(body, va, rows):
    return {r["offset"]: va + r["offset"] + 4 + struct.unpack_from("<i", body, r["offset"])[0]
            for r in rows}


def same_code(body, other, rows):
    diff = compare(body, other, rows)
    require(diff["bytes"] == 1241 and diff["relocation_bytes"] == 100
            and diff["equal_non_relocation_bytes"] == 1141, "unmasked erase byte changed")
    return diff["raw_difference_offsets"]


class Link:
    def __init__(self, data, symbol):
        self.data = data
        self.secs = sections(data)
        self.symbols = symtab(data, self.secs, ".symtab", ".strtab")
        (self.va, length), = [(v, n) for name, kind, _, v, n in self.symbols
                              if kind == 2 and symbol in name and n]
        require(length == 1241, "erase function size")
        self.body = read(data, self.secs, self.va, length)
        self.dynamic = {}
        names = symtab(data, self.secs, ".dynsym", ".dynstr")
        for address, info, add in struct.iter_unpack("<QQq", table(data, self.secs, ".rela.dyn")):
            kind = info & 0xffffffff
            if kind == 8 and info >> 32 == 0:
                self.dynamic[address] = add
            elif kind == 6 and add == 0:
                self.dynamic[address] = names[info >> 32][0]
        self.functions = {(n, v, size) for n, kind, section, v, size in self.symbols
                          if kind == 2 and section and size}

    def references(self, rows):
        # The auxiliary link retains .rela.text. Require exactly the historical
        # 25 offsets. Both GOTPCRELX opcode families link as GOTPCREL here.
        fields = {}
        for addr, info, add in struct.iter_unpack("<QQq", table(self.data, self.secs, ".rela.text")):
            if self.va <= addr < self.va + len(self.body):
                off = addr - self.va
                require(off not in fields, "duplicate relocation")
                fields[off] = (info & 0xffffffff, add, self.symbols[info >> 32])
        require(set(fields) == {row["offset"] for row in rows} and len(fields) == len(rows) == 25,
                "unexpected relocation inventory")
        return fields

    def bindings(self, rows, refs, locations, *, emitted=False, body=None):
        addresses = destinations(self.body if body is None else body, self.va, rows)
        result = {}
        for row in rows:
            off = row["offset"]
            addr = addresses[off]
            kind, add, (name, symtype, section, value, size) = refs[off]
            expected = 9 if row["type"] in (41, 42) else row["type"]
            why = f"bad binding +{off:#x}"
            require(kind == expected and (kind == 2 or add == -4), why)
            if off in IMPORTS:
                require(not section and name == IMPORTS[off], why)
                if off == 0x4cf:
                    unwind(self.data, self.secs, addr)
                else:
                    require(self.dynamic.get(addr) == name, why)
                result[off] = name
            elif kind == 2:
                # With a section symbol, the linker folds the object's offset
                # into the addend. LLD may move read-only data in the extra link.
                require(section and (not emitted or addr == value + add + 4), why)
                if off in CONSTANTS:
                    want = CONSTANTS[off]
                    require(read(self.data, self.secs, addr, len(want)) == want, why)
                    result[off] = want.hex()
                else:
                    require(off in LOCATIONS and addr in self.dynamic, why)
                    n, line, col = struct.unpack("<QII", read(self.data, self.secs, addr + 8, 16))
                    path = read(self.data, self.secs, self.dynamic[addr], n).decode()
                    require((path, line, col) == locations[off], why)
                    result[off] = (path, line, col)
            else:
                fn = addr if kind == 4 else self.dynamic.get(addr)
                # Match the complete, current mangled symbol, including its
                # monomorphization hash. Some equal-sized find functions share a stem.
                require(symtype == 2 and section and (name, fn, size) in self.functions, why)
                require(not emitted or fn == value, why)
                result[off] = (name, size)
        require(addresses[0x47c] == addresses[0x48c], "split bounds Location")
        return result


def prove_links(here, first, second, ordinary, rows, symbol, cargo, *, partial):
    root = here.parents[2]
    binary, manifest, indexmap, last = (
        ("hl_l1s_agerase_bin", "harness/bin", "hold-release/vendor/indexmap-2.10.0", ("l1/src/lib.rs", 506, 28))
        if partial else
        ("agent_erase_probe", "probe", "hold-reserve/vendor/indexmap-2.7.1", ("src/main.rs", 42, 28)))
    bounds = (str(root / ("src/node115-risk-spot-" + indexmap) / "src/map/core/entry.rs"), 202, 26)
    locations = {0x47c: bounds, 0x48c: bounds, 0x499: last}
    probes = [Link((directory / "release" / binary).read_bytes(), symbol) for directory in (first, second)]
    require(all(p.body == ordinary for p in probes), "stock build changed")
    command = cargo[:2] + ["rustc"] + cargo[3:] + [
        "--manifest-path", str(here / manifest / "Cargo.toml"), "--target-dir", str(first),
        "--bin", binary, "--", "-Clink-arg=-Wl,--emit-relocs"]
    subprocess.run(command, check=True, capture_output=True)
    witness = Link((first / "release" / binary).read_bytes(), symbol)
    refs = witness.references(rows)
    changes = same_code(ordinary, witness.body, rows)
    expected = witness.bindings(rows, refs, locations, emitted=True)
    for probe in probes:
        require(probe.bindings(rows, refs, locations) == expected, "linkage drift")
    # Mutate all fields after linking. Both ordinary and companion links must
    # reject redirections, even though the byte comparison masks those fields.
    for probe in (probes[0], witness):
        for off in refs:
            bad = bytearray(probe.body)
            bad[off] ^= 1
            try:
                probe.bindings(rows, refs, locations, emitted=probe is witness, body=bad)
            except ValueError:
                continue
            raise ValueError(f"accepted bad displacement at {off:#x}")
    # Stronger than a bit flip: redirect to a real, wrong function sharing
    # the stem originally checked by the packet. The partial sibling also
    # has the same length; the identity sibling is a second insert_full.
    probe = probes[0]
    off, stem = (0x8e, "$4find17h") if partial else (0x422, "$11insert_full17h")
    selected = destinations(probe.body, probe.va, rows)[off]
    alternatives = sorted({v for n, v, _ in probe.functions if stem in n and v != selected})
    require(alternatives, "missing sibling for misbinding control")
    bad = bytearray(probe.body)
    struct.pack_into("<i", bad, off, alternatives[0] - probe.va - off - 4)
    try:
        probe.bindings(rows, refs, locations, body=bad)
    except ValueError as exc:
        require(str(exc) == f"bad binding +{off:#x}", "wrong sibling rejection")
    else:
        raise ValueError("accepted different monomorphization")
    return dict(witness_sha256=digest(witness.body), witness_changes=changes,
                sibling_redirection_rejected=off,
                relocation_sites=len(refs), bad_displacements_rejected=2 * len(refs))


def verify_archive(here, body, captured, report, links, *, variant, write):
    """Recompute the archived report separately from the two ordinary builds."""
    raw = (here / "body.bin").read_bytes()
    saved = (here / "records.json").read_bytes()
    require((digest(raw), digest(saved)) == ARCHIVES[variant], "published evidence changed")
    rows = report["relocations"]
    changes = same_code(raw, body, rows)
    original = dict(report, source_body_sha256=digest(raw), comparison=compare(raw, captured, rows))
    require(saved == (json.dumps(original, indent=2) + "\n").encode(), "archived comparison drift")
    fresh = report["comparison"]
    require(fresh == compare(body, captured, rows) and report["source_body_sha256"] == digest(body),
            "live comparison drift")
    require(fresh["non_relocation_difference_offsets"] == original["comparison"]["non_relocation_difference_offsets"],
            "non-relocation result drift")
    summary = dict(links, variant=variant, archive_sha256=digest(raw), live_sha256=digest(body),
                   changed_offsets=changes, raw_equal_bytes=fresh["raw_equal_bytes"])
    if write:
        out = here.parents[2] / "work" / "agent-erase-replay" / variant
        out.mkdir(parents=True, exist_ok=True)
        (out / "body.bin").write_bytes(body)
        (out / "records.json").write_text(json.dumps(report, indent=2) + "\n")
        (out / "link.json").write_text(json.dumps(summary, indent=2) + "\n")
    print(json.dumps(summary, sort_keys=True))
