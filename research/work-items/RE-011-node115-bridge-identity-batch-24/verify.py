#!/usr/bin/env python3
"""Recompile node #115 bridge pruning, quorum, and member range-check bodies,
and follow every call, GOT slot, constant, Location, and jump table."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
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
PC32, CALL, GOT = 2, 4, (9, 41, 42)
RESUME = 0x63F0A50

# Start: (size, role) of the 13 previously unregistered #115 FDEs this packet adds.
RELEASE_NEW = {
    0x44D7860: (688, "Bridge2::prune (advance last_pruned_deposit_block_number and retain deposits/withdrawals)"),
    0x3CEA1D0: (874, "bridge::small_map::SmallMap<EthKey, FinishedDeposit>::retain"),
    0x3CEA540: (954, "bridge::small_map::SmallMap<WithdrawKey, BridgeTime>::retain"),
    0x422E0F0: (387, "has_bridge_quorum (strict 2/3 stake quorum over validator SmallMap)"),
    0x35AB4E0: (2426, "btree::remove::Handle::remove_leaf_kv (EthKey, FinishedDeposit)"),
    0x3DD16A0: (769, "Vec<(EthKey, FinishedDeposit)>::from_iter(btree_map::IntoIter)"),
    0x35C11E0: (696, "btree::navigate::NodeRef::lower_bound (EthKey, FinishedDeposit)"),
    0x35C0820: (486, "btree::navigate::NodeRef::lower_bound (WithdrawKey, BridgeTime)"),
    0x3878410: (530, "btree_map::ExtractIf::next (EthKey, FinishedDeposit)"),
    0x3877FA0: (530, "btree_map::ExtractIf::next (WithdrawKey, BridgeTime)"),
    0x454EC90: (531, "VecDeque<(EthKey, FinishedDeposit)>::retain_mut"),
    0x454FE50: (520, "VecDeque<(WithdrawKey, BridgeTime)>::retain_mut"),
}
CGU2_NEW = {
    0x364CC80: (614, "EpochSet<Members>::check_range (validator powers and epoch below MAX_VAL)"),
}
NEW = {**RELEASE_NEW, **CGU2_NEW}

# Already-registered bridge/foundation helper walked through to reach 0x35ab4e0.
VIA = {0x35B75C0}

BUILDS = [
    ("release", RELEASE_NEW, [
        ("prune_44d7860", 0x44D7860),
        ("has_quorum_422e0f0", 0x422E0F0),
    ]),
    ("cgu2", CGU2_NEW, [
        ("check_range_m", 0x364CC80),
    ]),
]

IMPORTS = {"memcmp", "memmove", "memcpy"}
SLOTS = {
    "_rjem_sdallocx": 0x64DF4A0,
    "_rjem_malloc": 0x64DF480,
    "_rjem_rallocx": 0x64DF580,
    "_rjem_realloc": 0x64DF588,
    "_rjem_mallocx": 0x64DF590,
    "7raw_vec12handle_error": 0x64DF498,
    "16panic_in_cleanup": 0x64DF4C0,
    "9panicking5panic": 0x64DF730,
    "9panicking9panic_fmt": 0x64DF6B8,
    "6option13unwrap_failed": 0x64DF830,
    "18handle_alloc_error": 0x64DF490,
}


def plain(name: str) -> str:
    for prefix in (".text.unlikely.", ".text."):
        name = name.removeprefix(prefix)
    return name


def remap_std():
    """Keep std paths at /rustc/COMMIT/ (as in 115) when the toolchain has rust-src installed."""
    sysroot = subprocess.check_output(["rustc", "+1.95.0", "--print", "sysroot"], text=True).strip()
    info = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    commit = next(line.split()[1] for line in info.splitlines() if line.startswith("commit-hash:"))
    return "--remap-path-prefix=%s/lib/rustlib/src/rust=/rustc/%s" % (sysroot, commit)


def build(tmp: Path, profile: str):
    """Compile the probe offline under an isolated CARGO_HOME and extract
    post-ThinLTO `.rcgu.o` text bodies, relocations, and data sections."""
    cmd = [
        "cargo", "+1.95.0", "rustc", "--offline", "--locked",
        "--manifest-path", str(HERE / "Cargo.toml"),
        "--target-dir", str(tmp / "target"), "--lib",
    ]
    if profile == "release":
        cmd.append("--release")
    else:
        cmd.extend(["--profile", profile])
    cmd.extend(["--", *FLAGS, remap_std()])
    env = dict(os.environ, CARGO_HOME=str(tmp / "cargo-home"), CARGO_BUILD_JOBS="8")
    subprocess.run(cmd, cwd=ROOT, check=True, env=env)

    bodies: dict[str, list[tuple[bytes, list[tuple[int, int, int, str]], dict]]] = {}
    global_data: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
    merged: dict[str, str] = {}
    deps = tmp / "target" / profile / "deps"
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

        is_probe = path.name.startswith("bridge_prune_quorum_probe.")
        local_data: dict[str, tuple[bytes, list[tuple[int, int, int, str]]]] = {}
        for section, body in tables.items():
            if section.startswith((".rodata", ".data.rel.ro")):
                local_data[plain(section)] = (body, rela(section))
        for index, (at_i, info, _, sec, value, sym_size) in enumerate(symbols):
            if 0 < sec < len(secs):
                sname = secs[sec]["name"]
                sym_name = plain(named(index))
                if is_probe and value == 0 and sname.startswith(".text."):
                    merged[sym_name] = plain(sname)
                elif sname.startswith((".rodata", ".data.rel.ro")):
                    if value == 0 and sym_size == 0:
                        entry = (tables[sname], rela(sname))
                    else:
                        end_i = value + sym_size if sym_size > 0 else len(tables[sname])
                        entry = (tables[sname][value:end_i], rela(sname) if value == 0 else [])
                    local_data[sym_name] = entry
                    if (info >> 4) != 0:  # STB_GLOBAL / STB_WEAK
                        global_data[sym_name] = entry
        if is_probe:
            for section, body in tables.items():
                if section.startswith(".text."):
                    bodies.setdefault(plain(section), []).append((body, rela(section), local_data))
    return bodies, global_data, merged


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

    def constant(name: str, va: int, fn_start: int, fn_symbol: str, local_data: dict, global_data: dict) -> str:
        """Verify a `.rodata` literal, `.data.rel.ro` Location, or `.rodata` jump table."""
        body, rela = local_data.get(name) or global_data[name]
        if not rela:
            require(at(va, len(body)) == body, "constant " + name)
            return "constant"
        if len(body) == 24 and len(rela) == 1:
            (off, _, add, text), = rela
            require(off == 0 and add == 0 and at(va + 8, 16) == body[8:], "location " + name)
            info, pointer = dynamic[va]
            plen = struct.unpack_from("<Q", body, 8)[0]
            text_entry = local_data.get(text) or global_data[text]
            path = text_entry[0][:plen]
            require(info == 8 and len(path) == plen and at(pointer, plen) == path,
                    "location path " + name)
            return "location"
        # Jump table of 32-bit PC-relative offsets back into the owning function.
        require(len(body) == 4 * len(rela) and len(rela) >= 2, "jump table " + name)
        target_tbl = at(va, len(body))
        for idx, (off, kind, add, sym) in enumerate(rela):
            require(off == idx * 4 and kind == PC32 and sym == fn_symbol, "jump table entry " + name)
            target_dest = va + struct.unpack_from("<i", target_tbl, off)[0]
            expected_dest = fn_start + add - off
            require(target_dest == expected_dest, f"jump table target {name}[{idx}]")
        return "jump_table"

    def slot(symbol: str, va: int) -> str:
        info, _add = dynamic[va]
        if symbol in IMPORTS:
            name = dynsym[info >> 32][0]
            require(dynstr[name:dynstr.index(b"\0", name)] == symbol.encode(), "import " + symbol)
            return symbol
        part, = [p for p in SLOTS if symbol.endswith(p)]
        require(SLOTS[part] == va and info == 8, "GOT slot " + part)
        return part

    def walk(symbol: str, start: int, new: dict, build_output, paired: dict):
        """Match one compiled body and recursively verify every callee and data target."""
        bodies, data, merged = build_output
        symbol = merged.get(symbol, symbol)
        require(paired.setdefault(symbol, start) == start, "identity " + symbol)
        if start not in new and start not in VIA:
            require(start in bounds or start == RESUME, "callee boundary " + hex(start))
            return {}
        size = bounds[start] - start
        target = at(start, size)
        for body, rela, local_data in bodies[symbol]:
            if len(body) != size or not all(k in (PC32, CALL, *GOT) for _, k, _, _ in rela):
                continue
            rows = [dict(offset=o, width=4, kind=k, addend=a) for o, k, a, _ in rela]
            cmp_res = compare(body, target, rows)
            if cmp_res["equal_non_relocation_bytes"] == cmp_res["non_relocation_bytes"]:
                break
        else:
            require(False, "no matching body for " + hex(start))

        found = {start: (body, target, rows)}
        for row, (off, kind, add, name) in zip(rows, rela):
            seen = start + off + 4 + struct.unpack_from("<i", target, off)[0]
            require(add == -4 and body[off:off + 4] == bytes(4), "RELA field")
            row["observed_destination"] = seen
            if kind == CALL:
                require(body[off - 1] in (0xE8, 0xE9), "call opcode")
                row["role"] = "call"
                found.update(walk(name, seen, new, build_output, paired))
            elif kind in GOT:
                row["role"] = slot(name, seen)
            else:
                require(kind == PC32, "relocation kind")
                row["role"] = constant(name, seen, start, symbol, local_data, data)
        return found

    (ROOT / "work").mkdir(exist_ok=True)
    matched = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        for profile, new, roots in BUILDS:
            output = build(Path(tmp) / profile, profile)
            paired: dict[str, int] = {}
            for root_sym, start in roots:
                trial = dict(paired)
                found = walk(root_sym, start, new, output, trial)
                matched.update(found)
                paired = trial
    require(set(matched) == set(NEW) | VIA, "walk coverage")

    objects, records = bytearray(), []
    for start, (size, name) in NEW.items():
        body, target, rows = matched[start]
        require(len(body) == size, "size " + hex(start))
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
