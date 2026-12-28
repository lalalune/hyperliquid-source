"""Compare the lock-order hash, reallocation cleanup and four conflict collectors on #115."""
import argparse
import json
from pathlib import Path
import runpy
import struct
import subprocess

import capstone

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
REG = runpy.run_path(str(HERE.parent / "RE-001-node115-lock-registry/rebuild.py"))
NAME, LIFE, PREV, MD = (REG[k] for k in ("NAME", "LIFE", "PREV", "MD"))
sha, read_va, require, name = (REG[k] for k in ("sha", "read_va", "require", "name"))
decode_lsda = runpy.run_path(str(ROOT / "tools/foundation_lsda_call_site.py"))["decode_lsda"]
OBSERVE, HASH, GROW, GUARD = 0x154b3b0, 0x15c07e0, 0x155a430, 0x154efa0
COLLECTORS = {0x153fc80: 0x14cac50, 0x2343b10: 0x231e050,
              0x477d230: 0x4787e90, 0x5b6f7f0: 0x5963a10}
ARCHIVES = ("bodies.bin", "observe.bin", "reserve.bin", "single-hash.bin")


def build(out, units):
    deps = out / "release/deps"
    folder = out / str(units)
    folder.mkdir(exist_ok=True)
    args = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Crelocation-model=pic",
            "-Coverflow-checks=off", f"-Ccodegen-units={units}", "-Csave-temps",
            "-L", f"dependency={deps}", "--out-dir", folder]
    for crate in ("node115_base", "parking_lot", "rustc_hash", "tikv_jemallocator"):
        lib, = deps.glob(f"lib{crate}-*.rlib")
        args.extend(["--extern", f"{crate}={lib}"])
    src = HERE.relative_to(ROOT)
    subprocess.run([*args, "--crate-type=rlib", "--crate-name=edge", src / "edge.rs"],
                   cwd=ROOT, check=True)
    subprocess.run([*args, "--crate-name=collect", "--extern", f"edge={folder}/libedge.rlib",
                    src / "collect.rs", "-Clto=thin"], cwd=ROOT, check=True)
    return [NAME["Object"](path.read_bytes()) for crate in ("collect", "edge")
            for path in sorted(folder.glob(f"collect.{crate}.*.rcgu.o"))]


def find(objects, marker):
    pair, = ((o, s) for o in objects for s in o.syms if s[1] == 2 and s[4] and marker in s[0])
    return pair


def unwind(image, frame, obj, sym, links):
    result = LIFE["program_frames"](image, frame, obj, sym)
    source, target = (bytes.fromhex(result[k]) for k in ("source_cie", "target_cie"))
    if frame["start"] not in COLLECTORS:
        require(source == target and result["lsda"] is None, "simple CIE")
        return result
    eh = obj.by_name[".eh_frame"]
    rels = {off: (kind, add, ref) for off, kind, add, ref in obj.rels(eh)}
    field, = (off for off, (k, a, ref) in rels.items() if (k, a, ref[2]) == (2, 0, sym[2]))
    back, = struct.unpack_from("<I", obj.section(eh), field - 4)
    kind, add, ref = rels[field - 4 - back + 19]
    require((kind, add, name(obj, ref)) == (2, 0, "DW.ref.rust_eh_personality"), "CIE RELA")
    pointer, = obj.rels(ref[2])
    slot = frame["cie"] + 19 + struct.unpack_from("<i", target, 19)[0]
    require(pointer[:3] == (0, 1, 0) and name(obj, pointer[3]) == "rust_eh_personality"
            and slot == 0x64efa28 and links[slot] == 0x5cad7b0, "personality pointer")
    require(source == target[:19] + bytes(4) + target[23:], "personality CIE")
    kind, add, ref = rels[field + 9]
    lsda = obj.section(ref[2])
    require((kind, add, ref[3]) == (2, 0, 0) and not obj.rels(ref[2]) and len(lsda) == 28
            and lsda == read_va(image, frame["lsda"], len(lsda)), "collector exception table")
    result.update(personality_slot=hex(slot), personality=hex(links[slot]), lsda_bytes=lsda.hex())
    return result


def native_edges(image, frames, links, imports):
    def decode(start, size):
        require(frames[start]["end"] == start + size, "native FDE")
        body = read_va(image, start, size)
        ins = {i.address: i for i in MD.disasm(body, start)}
        require(sum(i.size for i in ins.values()) == size, "incomplete instruction stream")
        return ins

    obs, grow = decode(OBSERVE, 2818), decode(GROW, 1915)
    for stream, sites in [(obs, [0x154b49e, 0x154b68b, 0x154ba89]), (grow, [0x155a674, 0x155a83d])]:
        require([pc for pc, i in stream.items() if i.mnemonic == "call"
                 and i.operands[0].type == capstone.CS_OP_IMM and i.operands[0].imm == HASH] == sites,
                "pair hash calls")
    for pc, target in [(0x154b5d2, 0x154b81d), (0x154b7c8, 0x154b845), (0x154bbde, 0x154bc2d)]:
        require(obs[pc].mnemonic == "je" and obs[pc].operands[0].imm == target, "equal pair branch")
    for pc, expected in [(0x154b476, REG["EDGES"]), (0x154b633, REG["EDGES"]),
                         (0x154b65f, REG["EDGES"]), (0x154b92a, 0x64df508),
                         (0x154bda0, REG["EDGES"] + 32), (0x154be10, 0x64e1070)]:
        ins = obs[pc]
        require(pc + ins.size + ins.disp == expected, "table or slot")
    require(links[0x64e1070] == GROW and imports[0x64df508] == "memcpy"
            and obs[0x154b922].operands[1].imm == 224
            and obs[0x154bd30].operands[2].imm == 112, "reserve and row sizes")
    va = frames[GROW]["lsda"]
    raw = read_va(image, va, 48)
    table = decode_lsda(raw, va, va)
    for call, pad, dest in [(0x155a674, 0x155ab7b, GUARD), (0x155a83d, 0x155ab90, 0x154eee0)]:
        row, = (r for r in table["call_sites"]
                if r["start_offset"] <= call - GROW < r["start_offset"] + r["byte_length"])
        require(row["action"] == 0 and int(row["landing_pad"], 16) == pad - GROW
                and grow[pad+8].mnemonic == "call" and grow[pad+8].operands[0].imm == dest,
                "growth cleanup edge")
    sites = [0x154b3c4, 0x154b3f5, 0x154b415, 0x154b476, 0x154b496, 0x154b49e,
             0x154b5d2, 0x154b633, 0x154b65f, 0x154b683, 0x154b68b, 0x154b7c8, 0x154b824,
             0x154b840, 0x154b845, 0x154b86c, 0x154b8ac, 0x154b8e3, 0x154b922, 0x154b92a,
             0x154ba32, 0x154ba81, 0x154ba89, 0x154bbde, 0x154bc32, 0x154bc37, 0x154bc95,
             0x154bca9, 0x154bcb5, 0x154bcc9, 0x154bd30, 0x154bd39, 0x154bd8e, 0x154bd94,
             0x154bd9a, 0x154bda0, 0x154bdae, 0x154bdb9, 0x154be10,
             0x155a674, 0x155a83d, 0x155ab83, 0x155ab98]
    records = [dict(site=hex(i.address), instruction=f"{i.mnemonic} {i.op_str}", raw=i.bytes.hex())
               for i in ((obs | grow)[pc] for pc in sites)]
    return dict(instructions=records, growth_lsda=hex(va), lsda_bytes=raw.hex(), table=table)


def run(out):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(sha(image) == PREV["DIGEST"], "node #115")
    _, extents, _ = PREV["fde_extents"](image)
    frames = {f["start"]: f for f in extents if f["section"] == ".text"}
    links, imports = PREV["relative_relocations"](image), LIFE["dynamic_symbols"](image)
    edges = native_edges(image, frames, links, imports)
    NAME["build"](out)
    objects = build(out, 16)
    single = build(out, 1)
    observer = find(objects, "4edge7observe")
    reserve = find(objects, "21do_reserve_and_handle")
    collector = find(objects, "9from_iter17")
    pair_hash = find(objects, "BuildHasher8hash_one")
    guard = find(objects, "prepare_resize")
    windows, bodies = [], bytearray()

    def native(va):
        return read_va(image, va, frames[va]["end"] - va)

    def bind(va, raw, obj, ref, field, kind):
        off = field["offset"]
        label = name(obj, ref)
        dest = va + off + 4 + struct.unpack_from("<i", raw, off)[0]
        require(field["addend"] == -4, "call displacement addend")
        edge = dict(offset=off, source_symbol=label, destination=hex(dest))
        if off in (119, 287):
            require(kind == 9 and dest == 0x64e0f20 and links[dest] == OBSERVE
                    and label == observer[1][0], "observer slot")
            edge["target"] = hex(OBSERVE)
        elif off == 335:
            require(kind == 4 and dest == COLLECTORS[va] and label == reserve[1][0], "reserve call")
            owner, sym = reserve
            rels = [dict(offset=x, kind=k, addend=a, width=4) for x, k, a, _ in owner.rels(sym[2])]
            cmp = PREV["compare"](owner.symbol_bytes(sym), native(dest), rels)
            require(cmp["relocation_qualified"], "existing RawVec reserve body")
            edge.update(reserve_sha256=sha(native(dest)), reserve_comparison=cmp)
        else:
            role = {76: "dealloc", 144: "malloc", 178: "memcpy", 376: "memcpy",
                    478: "capacity", 513: "dealloc", 521: "unwind"}[off]
            edge.update(LIFE["operand"](image, links, imports, obj, ref, role, dest, kind) or {})
        return edge

    for va, (obj, sym) in [(HASH, pair_hash), (GUARD, guard),
                           *((addr, collector) for addr in COLLECTORS)]:
        code, raw = obj.symbol_bytes(sym), native(va)
        refs = obj.rels(sym[2])
        rels = [dict(offset=x, kind=k, width=4, addend=a) for x, k, a, _ in refs]
        cmp = PREV["compare"](code, raw, rels)
        require(cmp["relocation_qualified"], f"{va:#x} off-mask differences")
        offsets = {HASH: [], GUARD: [76]}.get(va, [119, 144, 178, 287, 335, 376, 478, 513, 521])
        require([x for x, _, _, _ in refs] == offsets, "RELA set")
        calls = {i.address + i.size - va - 4 for i in MD.disasm(raw, va)
                 if i.mnemonic == "call" or (va == GUARD and i.mnemonic == "jmp")}
        require(calls == set(offsets), "full call coverage")
        operands = [bind(va, raw, obj, r[3], f, r[1]) for r, f in zip(refs, rels, strict=True)]
        cfi = unwind(image, frames[va], obj, sym, links)
        windows.append(dict(start=hex(va), symbol=sym[0], offset=len(bodies), body_sha256=sha(code),
                            native_sha256=sha(raw), comparison=cmp, relocations=rels,
                            operands=operands, unwind=cfi))
        bodies.extend(code)
        print(f"{va:#x}: {cmp['raw_equal_bytes']}/{len(raw)} raw, {len(refs)} RELA, CFI verified")
    (out / "bodies.bin").write_bytes(bodies)

    # A wrong destination inside a displacement survives the raw mask. Reject it by binding.
    first = windows[2]
    va = int(first["start"], 16)
    obj, sym = collector
    bad = bytearray(native(va))
    bad[119] ^= 8
    require(PREV["compare"](obj.symbol_bytes(sym), bad, first["relocations"])["relocation_qualified"],
            "control changed unmasked bytes")
    try:
        bind(va, bad, obj, obj.rels(sym[2])[0][3], first["relocations"][0], 9)
    except ValueError as exc:
        require(str(exc) == "observer slot", "unexpected rejection")
    else:
        raise ValueError("redirected observer accepted")
    # A changed slice stride must fail even the code-only comparison.
    pc = 0x153fcb9
    stride = next(MD.disasm(native(va)[pc - va:], pc))
    require(stride.mnemonic == "lea" and stride.disp == 56 and stride.disp_size == 1, "site stride")
    changed = bytearray(native(va))
    changed[pc - va + stride.disp_offset] = 48
    require(not PREV["compare"](obj.symbol_bytes(sym), changed, first["relocations"])["relocation_qualified"],
            "wrong stride accepted")
    print("Rejected a redirected observer slot and a 48-byte acquisition stride")

    excluded = []
    for va, (obj, sym), file in [(OBSERVE, observer, "observe.bin"),
                                 (GROW, find(objects, "14reserve_rehash17"), "reserve.bin"),
                                 (HASH, find(single, "BuildHasher8hash_one"), "single-hash.bin")]:
        local, raw = obj.symbol_bytes(sym), native(va)
        (out / file).write_bytes(local)
        mismatch = dict(start=hex(va), archive=file, symbol=sym[0], body_sha256=sha(local),
                        native_sha256=sha(raw), source_bytes=len(local), target_bytes=len(raw))
        if va == HASH:
            mismatch["comparison"] = PREV["compare"](local, raw, [])
            require(not mismatch["comparison"]["raw_equal"], "single unit control")
        excluded.append(mismatch)
        print(f"{va:#x}: excluded {file}, {len(local)} source vs {len(raw)} target bytes")
    report = dict(target_sha256=sha(image), windows=windows, edges=edges, excluded=excluded,
                  lockfile_sha256=sha((NAME["HERE"] / "Cargo.lock").read_bytes()),
                  capstone=capstone.__version__,
                  compiler=subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True).strip())
    (out / "comparison.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build_dir", type=Path)
    dest = parser.parse_args().build_dir.resolve()
    result = run(dest)
    NAME["verify_replay"](json.loads((HERE / "comparison.json").read_bytes()), result)
    for archive in ARCHIVES:
        require((HERE / archive).read_bytes() == (dest / archive).read_bytes(), archive)
    print("Reproduced six whole functions, their unwind metadata and all three negative comparisons")
