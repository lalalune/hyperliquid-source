#!/usr/bin/env python3
"""Recompile 11 previously unregistered node #115 bridge FDEs under pure
default rustc 1.95.0 release flags (zero crates.io deps, zero custom LLVM
flags) and verify every call, GOT slot, constant, static, vtable, Location,
omission control, and single-byte flip control."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, digest, require  # noqa: E402
from elf_index import sections  # noqa: E402
from fde_extents import eh_frame_records  # noqa: E402

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FLAGS = ["-C", "save-temps", "-C", "link-arg=-Wl,--unresolved-symbols=ignore-all"]
# The objects compared here are Linux x86-64. On that host the commands are the recorded ones; any other host has to name the
# target, and has no linker for it. Only compiler objects are read, never the linked file.
TARGET = "x86_64-unknown-linux-gnu"
NATIVE = sys.platform == "linux" and platform.machine() == "x86_64"
PC32, CALL, GOT = 2, 4, (9, 41, 42)
RESUME = 0x63F0A50

NEW = {
    0x4353110: (374, "saturating stake sum over SmallMap<[u8; 32], u64> iterator"),
    0x35BECA0: (376, "btree::search::NodeRef::search_tree (EthKey, UniqueKeyState<UserUsd>)"),
    0x45544D0: (311, "VecDeque<(EthKey, UniqueKeyState<UserUsd>)>::binary_search_by"),
    0x35BE700: (376, "btree::search::NodeRef::search_tree (EthKey, FinishedDeposit)"),
    0x4556720: (297, "VecDeque<(EthKey, FinishedDeposit)>::binary_search_by"),
    0x45450E0: (414, "slice::binary_search_by ((EthKey, FinishedDeposit))"),
    0x3CCBBB0: (1181, "bridge::small_map::SmallMap<EthKey, FinishedDeposit>::entry"),
    0x451F3B0: (425, "BTreeSet<[u8; 20]>::from_iter over SmallMap<[u8; 20], ()> keys"),
    0x4557490: (812, "VecDeque<(WithdrawalKey, BridgeTime)>::binary_search_by"),
    0x46EF6D0: (58, "<T as fmt::Display>::fmt forwarding to Debug"),
    0x54C9B80: (235, "freeze height range check (LazyLock + saturating_add(50_000))"),
}

IMPORTS = {"memcmp", "memmove", "memcpy"}
SLOTS = {
    "_rjem_sdallocx": 0x64DF4A0,
    "_rjem_malloc": 0x64DF480,
    "18handle_alloc_error": 0x64DF490,
    "4core3fmt5write": 0x64DF6F0,
    "5futexNtB5_4Once4call": 0x64DF9F0,
    "14driftsort_main17h": 0x64E4E08,
}


def plain(name: str) -> str:
    for prefix in (".text.unlikely.", ".text."):
        name = name.removeprefix(prefix)
    return name


def build(tmp: Path):
    """Compile the probe offline under an isolated CARGO_HOME and extract
    post-ThinLTO `.rcgu.o` text bodies, relocations, and data sections."""
    cmd = [
        "cargo", "+1.95.0", "rustc", "--release", "--offline", "--locked",
        "--manifest-path", str(HERE / "Cargo.toml"),
        "--target-dir", str(tmp / "target"), *([] if NATIVE else ["--target", TARGET]), "--lib", "--", *FLAGS,
        *([] if NATIVE else ["-Clinker=true"]),
    ]
    env = dict(os.environ, CARGO_HOME=str(tmp / "cargo-home"), CARGO_BUILD_JOBS="8")
    subprocess.run(cmd, cwd=ROOT, check=True, env=env)

    bodies: dict[str, list[tuple[bytes, list[tuple[int, int, int, str]], dict]]] = {}
    global_data: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    deps = tmp / "target" / ("." if NATIVE else TARGET) / "release" / "deps"
    for path in sorted(deps.glob("*.rcgu.o")):
        raw = path.read_bytes()
        secs = sections(raw)
        tables = {s["name"]: raw[s["offset"]:s["offset"] + s["size"]] for s in secs}
        symbols = list(struct.iter_unpack("<IBBHQQ", tables[".symtab"]))
        strings = tables[".strtab"]

        def named(index: int) -> str:
            at_i, _, _, sec, _, _ = symbols[index]
            return strings[at_i:strings.index(b"\0", at_i)].decode() or secs[sec]["name"]

        def rela(section: str):
            return sorted(
                (off, info & 0xFFFFFFFF, add, plain(named(info >> 32)))
                for off, info, add in struct.iter_unpack("<QQq", tables.get(".rela" + section, b""))
            )

        is_probe = path.name.startswith("bridge_batch25_probe.")
        local_data: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
        for section, body in tables.items():
            if section.startswith((".rodata", ".data.rel.ro")):
                local_data[plain(section)] = (body, rela(section))
        for index, (at_i, info, _, sec, value, sym_size) in enumerate(symbols):
            if 0 < sec < len(secs):
                sname = secs[sec]["name"]
                sym_name = plain(named(index))
                if sname.startswith((".rodata", ".data.rel.ro")):
                    if value == 0 and sym_size == 0:
                        entry = (tables[sname], rela(sname))
                    else:
                        end_i = value + sym_size if sym_size > 0 else len(tables[sname])
                        entry = (tables[sname][value:end_i], rela(sname) if value == 0 else [])
                    local_data[sym_name] = entry
                    if (info >> 4) != 0:
                        global_data[sym_name] = entry
        if is_probe:
            for section, body in tables.items():
                if section.startswith(".text."):
                    bodies.setdefault(plain(section), []).append((body, rela(section), local_data))
    return bodies, global_data


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args()

    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == SHA, "artifact digest")
    bounds = {f["start"]: f["end"] for f in eh_frame_records(image)[1]}
    secs = {s["name"]: s for s in sections(image)}

    def table(name: str) -> bytes:
        return image[secs[name]["offset"]:secs[name]["offset"] + secs[name]["size"]]

    def at(va: int, size: int) -> bytes:
        home, = [
            s for s in secs.values()
            if s["address"] and s["name"] != ".bss"
            and s["address"] <= va and va + size <= s["address"] + s["size"]
        ]
        start = home["offset"] + va - home["address"]
        return image[start:start + size]

    dynamic = {
        off: (info, add)
        for name in (".rela.dyn", ".rela.plt")
        if name in secs
        for off, info, add in struct.iter_unpack("<QQq", table(name))
    }
    dynsym = list(struct.iter_unpack("<IBBHQQ", table(".dynsym")))
    dynstr = table(".dynstr")
    bss = secs[".bss"]
    data_sec = secs[".data"]

    def in_rw_static(va: int) -> bool:
        return (
            (bss["address"] <= va < bss["address"] + bss["size"])
            or (data_sec["address"] <= va < data_sec["address"] + data_sec["size"])
        )

    def slot(symbol: str, va: int) -> str:
        info, _add = dynamic[va]
        if symbol in IMPORTS:
            name = dynsym[info >> 32][0]
            require(dynstr[name:dynstr.index(b"\0", name)] == symbol.encode(), "import " + symbol)
            return symbol
        matches = [p for p in SLOTS if p in symbol]
        require(len(matches) == 1, "unrecognized GOT slot " + symbol)
        part = matches[0]
        require(SLOTS[part] == va and info == 8, "GOT slot " + part)
        return part

    def pc32_role(name: str, va: int, add: int, local_data: dict, global_data: dict, static_bases: dict) -> str:
        """Verify every R_X86_64_PC32 target: fn pointer, static data/LazyLock,
        .rodata constant, .data.rel.ro Location, or .data.rel.ro FnMut vtable."""
        if (name.startswith(".data.") and not name.startswith(".data.rel.ro")) or name.startswith(".bss."):
            require(in_rw_static(va), "static rw section " + name)
            base = va - (add + 4)
            prev = static_bases.setdefault(name, base)
            require(prev == base, f"static base mismatch {name}: {hex(prev)} vs {hex(base)}")
            return "static_once" if add != -4 else "static_data"
        entry = local_data.get(name) or global_data.get(name)
        if entry is None:
            # Function pointer taken via lea (%rip), %rax (e.g., Debug::fmt in 0x46ef6d0).
            require(va in bounds, "fn_ptr boundary " + hex(va) + " " + name)
            return "fn_ptr"
        body, rela = entry
        if not rela:
            require(at(va, len(body)) == body, "constant " + name)
            return "constant"
        if len(body) == 24 and len(rela) == 1:
            (off, _, radd, text), = rela
            require(off == 0 and radd == 0 and at(va + 8, 16) == body[8:], "location " + name)
            info, pointer = dynamic[va]
            plen = struct.unpack_from("<Q", body, 8)[0]
            text_entry = local_data.get(text) or global_data[text]
            path = text_entry[0][:plen]
            require(info == 8 and len(path) == plen and at(pointer, plen) == path, "location path " + name)
            return "location"
        # FnMut vtable in .data.rel.ro (40 bytes: drop=0, size=8, align=8, 2 fn pointers).
        require(len(body) == 40 and len(rela) == 2, "vtable layout " + name)
        require(at(va, 24) == body[:24], "vtable header " + name)
        for off, _, _, _ in rela:
            require(off in (24, 32), "vtable slot offset " + name)
            info, target_fn = dynamic[va + off]
            require(info == 8 and target_fn in bounds, "vtable target FDE " + hex(target_fn))
        return "vtable"

    (ROOT / "work").mkdir(exist_ok=True)
    matched = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        bodies, global_data = build(Path(tmp))
        all_entries = [
            (sym, body, rela, local_data)
            for sym, variants in bodies.items()
            for (body, rela, local_data) in variants
        ]
        used_syms: dict[str, int] = {}
        for start, (size, _role) in NEW.items():
            require(bounds[start] - start == size, "FDE size " + hex(start))
            target = at(start, size)
            hit = None
            for sym, body, rela, local_data in all_entries:
                if len(body) != size or not all(k in (PC32, CALL, *GOT) for _, k, _, _ in rela):
                    continue
                rows = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rela]
                cmp_res = compare(body, target, rows)
                if cmp_res["equal_non_relocation_bytes"] == cmp_res["non_relocation_bytes"]:
                    hit = (sym, body, target, rows, rela, local_data)
                    break
            require(hit is not None, "no matching body for " + hex(start))
            sym, body, target, rows, rela, local_data = hit
            require(used_syms.setdefault(sym, start) == start, "duplicate symbol match " + sym)
            static_bases: dict[str, int] = {}
            for row, (off, kind, add, name) in zip(rows, rela):
                seen = start + off + 4 + struct.unpack_from("<i", target, off)[0]
                require(body[off:off + 4] == bytes(4), "RELA field")
                row["observed_destination"] = seen
                if kind == CALL:
                    require(add == -4 and body[off - 1] in (0xE8, 0xE9), "call opcode")
                    require(seen in bounds or seen == RESUME, "callee boundary " + hex(seen))
                    row["role"] = "call"
                elif kind in GOT:
                    require(add == -4, "GOT addend")
                    row["role"] = slot(name, seen)
                else:
                    require(kind == PC32, "relocation kind")
                    row["role"] = pc32_role(name, seen, add, local_data, global_data, static_bases)
            matched[start] = (body, target, rows)

    objects, records = bytearray(), []
    for start, (size, name) in NEW.items():
        body, target, rows = matched[start]
        result = compare(body, target, rows)
        require(result["relocation_qualified"] and not result["raw_equal"], "comparison")
        for i in range(len(rows)):
            require(
                not compare(body, target, rows[:i] + rows[i + 1:])["relocation_qualified"],
                "missing relocation undetected",
            )
        masked = {r["offset"] + i for r in rows for i in range(4)}
        flips = sorted({i * (size - 1) // 31 for i in range(32)} - masked)
        for off in flips:
            bad = bytearray(body)
            bad[off] ^= 1
            require(not compare(bad, target, rows)["relocation_qualified"], "undetected flip")
        records.append(dict(
            name=name,
            start=start,
            end=start + size,
            source_offset=len(objects),
            source_body_sha256=digest(body),
            target_sha256=digest(target),
            relocations=rows,
            comparison=result,
            omissions_rejected=len(rows),
            flips_rejected=flips,
        ))
        objects.extend(body)

    report = dict(
        sha256=SHA,
        flags=FLAGS,
        rustc=subprocess.check_output(["rustc", "+1.95.0", "--version"], text=True).strip(),
        records=records,
    )
    for path, content in [
        (HERE / "bodies.bin", bytes(objects)),
        (HERE / "records.json", (json.dumps(report, indent=1) + "\n").encode()),
    ]:
        if args.write:
            path.write_bytes(content)
        require(path.read_bytes() == content, path.name + " drift")
    for r in records:
        c = r["comparison"]
        print(
            hex(r["start"]),
            r["name"],
            f"{c['equal_non_relocation_bytes']}/{c['non_relocation_bytes']} outside RELA,",
            f"{c['raw_equal_bytes']}/{c['bytes']} raw, {r['omissions_rejected']} omissions and",
            f"{len(r['flips_rejected'])} flips rejected",
        )
    print(
        "total",
        len(records),
        "FDEs,",
        sum(len(r["relocations"]) for r in records),
        "relocations,",
        sum(len(r["flips_rejected"]) for r in records),
        "flips,",
        len(objects),
        "bytes",
    )


if __name__ == "__main__":
    main()
