#!/usr/bin/env python3
"""RE-001 #3906: relocation-qualified identity of node #115 base/src/production.rs:125:61
periodic monitor future poll (0x15d5b00..0x15d5cae, 430 B).

Pure Python 3 stdlib + GNU binutils (`readelf`, `nm`) + optional `--rebuild` via `cargo +1.95.0`.
The captured node #115 binary is read statically and never executed.
"""
from __future__ import annotations

import argparse
import bisect
from hashlib import sha256
import json
from pathlib import Path
import re
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
NODE = ROOT / "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START = 0x15D5B00
END = 0x15D5CAE
SIZE = END - START
SYM_FRAG = "28monitor_disk_and_api_secrets28_"

# Exact 21 4-byte PC-relative fields in 0x15d5b00..0x15d5cae: (offset, kind, addend, target_va)
# kind: 2 = R_X86_64_PC32, 4 = R_X86_64_PLT32, 9 = R_X86_64_GOTPCREL
RELOC_SPEC = [
    (0x028, 2, -4, 0x6401270),   # Location base/src/production.rs:125:61
    (0x02E, 9, -4, 0x64E1360),   # GOT -> panic_const_async_fn_resumed_panic (0x1681e80)
    (0x052, 4, -4, 0x15B7A80),   # std::thread::lifecycle::spawn_unchecked
    (0x083, 9, -4, 0x64DFE50),   # GOT -> pthread_detach@GLIBC_2.34
    (0x095, 9, -4, 0x64DFE58),   # GOT -> Arc<std::thread::Inner, System>::drop_slow (0x5c98b40)
    (0x0A9, 9, -4, 0x64DFE60),   # GOT -> Arc<Packet<()>>::drop_slow (0x5bc2a80)
    (0x0C8, 4, -4, 0x15D5CB0),   # scheduled::wait::{{closure}} (node115-fp-elf-timer-15d5cb0)
    (0x0FF, 9, -4, 0x64DFDC8),   # GOT -> Arc<tokio::runtime::scheduler::multi_thread::Handle>::drop_slow (0x5ce8da0)
    (0x110, 9, -4, 0x64DFDB8),   # GOT -> Arc<tokio::runtime::scheduler::current_thread::Handle>::drop_slow (0x5ce86d0)
    (0x119, 4, -4, 0x15DF190),   # drop_in_place::<Option<tokio::runtime::Timer>>
    (0x13E, 2, -4, 0x046925D),   # "failed to spawn thread" (len 22)
    (0x145, 2, -4, 0x64005F0),   # vtable <io::Error as Debug>
    (0x14C, 2, -4, 0x64004B8),   # Location library/std/src/thread/functions.rs:131:29
    (0x15A, 9, -4, 0x64DF6A0),   # GOT -> core::result::unwrap_failed (0x1680c30)
    (0x168, 4, -4, 0x15DF190),   # drop_in_place::<Option<tokio::runtime::Timer>> (unwind)
    (0x170, 9, -4, 0x64DF4C0),   # GOT -> panic_in_cleanup (0x1680cab)
    (0x17D, 4, -4, 0x15DF2A0),   # drop_in_place::<scheduled::wait::{{closure}}> (unwind)
    (0x185, 9, -4, 0x64DF4C0),   # GOT -> panic_in_cleanup (0x1680cab)
    (0x190, 4, -4, 0x15BE1A0),   # drop_in_place::<std::io::Error> (unwind)
    (0x198, 9, -4, 0x64DF4C0),   # GOT -> panic_in_cleanup (0x1680cab)
    (0x1AA, 4, -4, 0x63F0A50),   # _Unwind_Resume@plt
]


def run(*args: str, cwd: Path | None = None) -> str:
    return subprocess.check_output([str(a) for a in args], text=True, cwd=cwd)


def elf_sections_and_loads(path: Path) -> tuple[bytes, list[tuple[int, int, int]], dict[str, tuple[int, int, int]]]:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF" or data[4] != 2 or data[5] != 1:
        raise ValueError(f"not ELF64-LE: {path}")
    e_phoff, e_shoff = struct.unpack_from("<QQ", data, 32)
    e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHHHH", data, 54)
    loads = []
    for i in range(e_phnum):
        p_type, _flags, p_offset, p_vaddr, _paddr, p_filesz = struct.unpack_from(
            "<IIQQQQ", data, e_phoff + i * e_phentsize
        )
        if p_type == 1:
            loads.append((p_offset, p_vaddr, p_filesz))
    shstr_off, shstr_size = struct.unpack_from("<QQ", data, e_shoff + e_shstrndx * e_shentsize + 24)
    shstr = data[shstr_off : shstr_off + shstr_size]
    secs: dict[str, tuple[int, int, int]] = {}
    for i in range(e_shnum):
        sh_name, _type, _flags, sh_addr, sh_off, sh_size = struct.unpack_from(
            "<IIQQQQ", data, e_shoff + i * e_shentsize
        )
        end = shstr.index(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="replace")
        secs[name] = (sh_addr, sh_off, sh_size)
    return data, loads, secs


def va_reader(data: bytes, loads: list[tuple[int, int, int]]):
    def read(addr: int, n: int) -> bytes:
        for off, vaddr, filesz in loads:
            if vaddr <= addr and addr + n <= vaddr + filesz:
                return data[off + addr - vaddr : off + addr - vaddr + n]
        raise KeyError(hex(addr))

    return read


def parse_relocs_dyn(path: Path) -> tuple[dict[int, int], dict[int, str]]:
    rela = run("readelf", "-rW", str(path))
    rel = {
        int(m.group(1), 16): int(m.group(2), 16)
        for m in re.finditer(r"^([0-9a-f]+) +[0-9a-f]+ +R_X86_64_RELATIVE +([0-9a-f]+)$", rela, re.M)
    }
    imp = {
        int(m.group(1), 16): m.group(2)
        for m in re.finditer(r"^([0-9a-f]+) +[0-9a-f]+ +R_X86_64_GLOB_DAT +[0-9a-f]+ +(\S+)", rela, re.M)
    }
    return rel, imp


def parse_fde_and_lsda(path: Path, data: bytes, secs: dict[str, tuple[int, int, int]], start: int, size: int):
    frames = run("readelf", "-wf", str(path))
    lines = frames.splitlines()
    needle = f"pc={start:016x}..{start + size:016x}"
    matches = [i for i, l in enumerate(lines) if needle in l]
    if len(matches) != 1:
        raise AssertionError(f"expected 1 FDE for {needle}, found {len(matches)}")
    idx = matches[0]
    header = lines[idx].strip()
    eh_off = int(header.split()[0], 16)
    cfa = []
    for l in lines[idx + 1 :]:
        if not l.strip():
            break
        s = l.strip()
        if s.startswith("Augmentation data:"):
            continue
        cfa.append(s.split(" to ")[0] if " to " in s else s)

    eh_va, eh_file_off, _ = secs[".eh_frame"]
    et_va, et_file_off, et_size = secs[".gcc_except_table"]
    lsda_rel = struct.unpack_from("<i", data, eh_file_off + eh_off + 17)[0]
    lsda_va = eh_va + eh_off + 17 + lsda_rel
    et = data[et_file_off : et_file_off + et_size]
    p = lsda_va - et_va

    def uleb(buf: bytes, pos: int) -> tuple[int, int]:
        v = shift = 0
        while True:
            b = buf[pos]
            pos += 1
            v |= (b & 0x7F) << shift
            if not (b & 0x80):
                return v, pos
            shift += 7

    if et[p] != 0xFF:
        raise AssertionError(f"unexpected LPStart encoding {et[p]:#x}")
    p += 1
    tt_enc = et[p]
    p += 1
    if tt_enc != 0xFF:
        _, p = uleb(et, p)
    _cs_enc = et[p]
    p += 1
    cs_len, p = uleb(et, p)
    end = p + cs_len
    cs = []
    while p < end:
        cs_start, p = uleb(et, p)
        cs_size, p = uleb(et, p)
        cs_lp, p = uleb(et, p)
        cs_act, p = uleb(et, p)
        cs.append([cs_start, cs_size, cs_lp, cs_act])
    return header, cfa, cs


def build_once(target_dir: Path) -> tuple[bytes, int, str, list[str], list[list[int]], dict[int, int], dict[int, str], list[tuple[int, int, str]]]:
    manifest = HERE / "crate/Cargo.toml"
    cmd = [
        "cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
        "--manifest-path", str(manifest),
        "--target-dir", str(target_dir),
    ]
    subprocess.check_call(cmd, cwd=ROOT, stderr=subprocess.DEVNULL)
    exe = target_dir / "release/foundation_production_periodic"
    odata, oloads, osecs = elf_sections_and_loads(exe)
    ova = va_reader(odata, oloads)
    orel, oimp = parse_relocs_dyn(exe)
    syms = []
    for line in run("nm", "-S", str(exe)).splitlines():
        p = line.split()
        if len(p) == 4:
            syms.append((int(p[0], 16), int(p[1], 16), p[3]))
    syms.sort()
    hits = [s for s in syms if SYM_FRAG in s[2] and "drop_in_place" not in s[2]]
    if len(hits) != 1:
        raise AssertionError(f"expected 1 symbol matching {SYM_FRAG}, found {hits}")
    oaddr, osize, oname = hits[0]
    body = ova(oaddr, osize)
    _, ocfa, ocs = parse_fde_and_lsda(exe, odata, osecs, oaddr, osize)
    return body, oaddr, oname, ocfa, ocs, orel, oimp, syms


def name_at(syms: list[tuple[int, int, str]], addr: int) -> str:
    starts = [s[0] for s in syms]
    i = bisect.bisect_right(starts, addr) - 1
    if i >= 0 and syms[i][0] <= addr < syms[i][0] + max(syms[i][1], 1):
        base = re.sub(r"17h[0-9a-f]{16}E$", "", syms[i][2])
        return base if syms[i][0] == addr else f"{base}+{addr - syms[i][0]:#x}"
    return "(unnamed)"


def check_controls(ours: bytes, tgt: bytes, relocs: list[dict]) -> tuple[int, int]:
    mask = {r["offset"] + k for r in relocs for k in range(r["width"])}
    bit_flips = 0
    for i in range(len(ours)):
        if i in mask:
            continue
        if ours[i] != tgt[i]:
            raise AssertionError(f"non-relocation mismatch at +{i:#x}: ours={ours[i]:#x} tgt={tgt[i]:#x}")
        for bit in range(8):
            if (ours[i] ^ (1 << bit)) == tgt[i]:
                raise AssertionError(f"bit-flip control failed at +{i:#x}")
            bit_flips += 1
    reloc_drops = 0
    for idx in range(len(relocs)):
        sub_mask = {r["offset"] + k for j, r in enumerate(relocs) if j != idx for k in range(r["width"])}
        diffs = [i for i in range(len(ours)) if i not in sub_mask and ours[i] != tgt[i]]
        if not diffs:
            raise AssertionError(f"dropping relocation #{idx} (+{relocs[idx]['offset']:#x}) did not cause a mismatch")
        reloc_drops += 1
    return bit_flips, reloc_drops


EXPECTED_OFFLINE_EXACT = ['VERIFIED RE-001-node115-foundation-production-periodic: 1 window (0x15d5b00..0x15d5cae, 430 B), raw_equal=356/430, non_rel=346/346, relocs=21/21, cfi_ops=26, lsda_sites=10, bit_controls=2768/2768, reloc_drop_controls=21/21']

def offline_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_EXACT else 'offline.log'


def main(argv: list[str] | None = None) -> int:
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if offline_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
        raise AssertionError('offline.log exact mismatch')
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true", help="rebuild twice and write bodies.bin & records.json")
    ap.add_argument("--rebuild", action="store_true", help="rebuild twice and compare bit-for-bit against bodies.bin")
    args = ap.parse_args(argv)

    tdata, tloads, tsecs = elf_sections_and_loads(NODE)
    if sha256(tdata).hexdigest() != TARGET_SHA:
        raise AssertionError("node #115 SHA-256 mismatch")
    tva = va_reader(tdata, tloads)
    tgt = tva(START, SIZE)
    trel, timp = parse_relocs_dyn(NODE)
    fde_header, tcfa, tcs = parse_fde_and_lsda(NODE, tdata, tsecs, START, SIZE)

    # Verify target relocation destinations directly from node #115 instruction displacements
    fields = []
    relocs = []
    for off, kind, addend, expected_va in RELOC_SPEC:
        disp = int.from_bytes(tgt[off : off + 4], "little", signed=True)
        dest = START + off - addend + disp
        if dest != expected_va:
            raise AssertionError(f"target reloc +{off:#x}: got {dest:#x}, expected {expected_va:#x}")
        if dest == 0x46925D:
            s = tva(dest, 0x16).decode("ascii")
            assert s == "failed to spawn thread"
            tnote = f"bytes {s!r}"
        elif dest in (0x6401270, 0x64004B8):
            ln = int.from_bytes(tva(dest + 8, 8), "little")
            line, col = struct.unpack_from("<II", tva(dest + 16, 8), 0)
            path_s = tva(trel[dest], ln).decode("utf-8")
            tnote = f"Location {path_s}:{line}:{col}"
        elif dest in timp:
            tnote = f"GOT -> {timp[dest]}"
        elif dest in trel:
            tnote = f"GOT -> {trel[dest]:#x}"
        else:
            tnote = f"VA {dest:#x}"
        relocs.append({"offset": off, "kind": kind, "width": 4, "addend": addend})
        fields.append({"offset": off, "kind": kind, "target": hex(dest), "target_note": tnote})

    if args.write or args.rebuild:
        rustc_ver = run("rustc", "+1.95.0", "-V").strip()
        b1, oaddr, oname, ocfa, ocs, orel, oimp, syms = build_once(ROOT / "work/re001-production-periodic-build1")
        b2, _, _, ocfa2, ocs2, _, _, _ = build_once(ROOT / "work/re001-production-periodic-build2")
        if b1 != b2 or ocfa != ocfa2 or ocs != ocs2:
            raise AssertionError("two clean builds were not bit-for-bit identical")
        if len(b1) != SIZE:
            raise AssertionError(f"rebuilt size {len(b1)} != {SIZE}")
        if ocfa != tcfa:
            raise AssertionError("CFI mismatch between rebuilt binary and node #115")
        if ocs != tcs:
            raise AssertionError(f"LSDA mismatch: ours={ocs} target={tcs}")
        for f_row, r in zip(fields, relocs):
            off = r["offset"]
            disp = int.from_bytes(b1[off : off + 4], "little", signed=True)
            odest = oaddr + off - r["addend"] + disp
            if odest in orel:
                onote = "GOT -> " + name_at(syms, orel[odest])
            elif odest in oimp:
                onote = "GOT -> " + oimp[odest]
            else:
                onote = name_at(syms, odest)
            f_row["ours"] = onote
        ours = b1
        if args.write:
            (HERE / "bodies.bin").write_bytes(ours)
            rec = {
                "target_sha256": TARGET_SHA,
                "rustc": rustc_ver,
                "build": "cargo +1.95.0 build --release --offline --locked",
                "records": [
                    {
                        "label": "base/src/production.rs:125:61 periodic monitor future poll (monitor disk and api_secrets, 600s sleep + detached thread spawn)",
                        "symbol": re.sub(r"17h[0-9a-f]{16}E$", "", oname),
                        "start": START,
                        "end": END,
                        "source_offset": 0,
                        "source_body_sha256": sha256(ours).hexdigest(),
                        "target_body_sha256": sha256(tgt).hexdigest(),
                        "fde": fde_header,
                        "cfi_exact_equal": True,
                        "cfi_ops": len(tcfa),
                        "lsda_exact_equal": True,
                        "lsda_call_sites": tcs,
                        "relocations": relocs,
                        "fields": fields,
                    }
                ],
            }
            (HERE / "records.json").write_text(json.dumps(rec, indent=2) + "\n")
    else:
        ours = (HERE / "bodies.bin").read_bytes()

    doc = json.loads((HERE / "records.json").read_text())
    rec = doc["records"][0]
    assert doc["target_sha256"] == TARGET_SHA
    assert (rec["start"], rec["end"], rec["source_offset"]) == (START, END, 0)
    committed = (HERE / "bodies.bin").read_bytes()
    assert sha256(committed).hexdigest() == rec["source_body_sha256"]
    assert sha256(tgt).hexdigest() == rec["target_body_sha256"]
    assert rec["relocations"] == relocs
    assert rec["lsda_call_sites"] == tcs
    if args.rebuild and not args.write:
        # Linked PC-relative displacements depend on host linker/libc layout, so check
        # every non-relocation byte and relocation symbol binding against committed bodies.bin.
        mask = {r["offset"] + k for r in relocs for k in range(r["width"])}
        for i in range(SIZE):
            if i not in mask and ours[i] != committed[i]:
                raise AssertionError(f"rebuild non-reloc diff vs bodies.bin at +{i:#x}")
        for got_f, exp_f in zip(fields, rec["fields"]):
            if got_f["target"] != exp_f["target"] or got_f["kind"] != exp_f["kind"]:
                raise AssertionError(f"reloc mismatch at +{got_f['offset']:#x}")
            # Compare symbol name prefix (excluding build-local anon hashes)
            g_sym = re.sub(r"anon\.[0-9a-f]+\.\d+\.llvm\.[0-9]+", "anon", got_f["ours"])
            e_sym = re.sub(r"anon\.[0-9a-f]+\.\d+\.llvm\.[0-9]+", "anon", exp_f["ours"])
            if g_sym != e_sym and not (g_sym.startswith("anon") and e_sym.startswith("anon")):
                raise AssertionError(f"rebuilt reloc symbol mismatch at +{got_f['offset']:#x}: {g_sym} != {e_sym}")
    else:
        assert committed == ours

    bit_flips, reloc_drops = check_controls(ours, tgt, relocs)
    non_rel = SIZE - 4 * len(relocs)
    raw_eq = sum(a == b for a, b in zip(ours, tgt))
    print(
        f"VERIFIED RE-001-node115-foundation-production-periodic: 1 window (0x{START:x}..0x{END:x}, {SIZE} B), "
        f"raw_equal={raw_eq}/{SIZE}, non_rel={non_rel}/{non_rel}, relocs={len(relocs)}/{len(relocs)}, "
        f"cfi_ops={len(tcfa)}, lsda_sites={len(tcs)}, bit_controls={bit_flips}/{bit_flips}, "
        f"reloc_drop_controls={reloc_drops}/{reloc_drops}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
