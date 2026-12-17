"""RE-010 #3919. Compare the two upper spot try_process -> Vec -> Map paths."""
import argparse
import io
import json
import os
import re
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

import elftools
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image
from byte_progress import compare, digest, require

SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
# books offset -> caller, call site, try_process, SpecFromIter, Map::try_fold
PATHS = {
    0x3ad8: (0x592fd30, 0x5930538, 0x50f9bc0, 0x5b7db70, 0x5440250),
    0x4648: (0x5932490, 0x5932c98, 0x50f90b0, 0x5b8b400, 0x543fb50),
}
GOT = {
    "_rjem_malloc": (0x64df480, 0x6355830),
    "_rjem_sdallocx": (0x64df4a0, 0x635de30),
    "panic_in_cleanup": (0x64df4c0, 0x1680cab),
    "handle_error": (0x64df498, 0x141e264),
}
DIRECT = {"drop_residual": 0x50f0280, "do_reserve_and_handle": 0x5963a10, "_Unwind_Resume": 0x63f0a50}
FIELDS = {
    "try_process": [(0x38, "SpecFromIter"), (0xc6, "_rjem_sdallocx"), (0xe8, "drop_residual"),
                    (0xf0, "_Unwind_Resume"), (0xf6, "panic_in_cleanup")],
    "SpecFromIter": [(0x23, "try_fold"), (0x50, "_rjem_malloc"), (0xd7, "try_fold"),
                     (0x115, "do_reserve_and_handle"), (0x168, "handle_error"),
                     (0x186, "_rjem_sdallocx"), (0x18e, "_Unwind_Resume")],
}
SYMBOLS = {
    "drop_residual": "drop_in_place$LT$core..result..Result$LT$core..convert..Infallible$C$spot_collect..err..L1Err$GT$$GT$",
    "handle_error": "5alloc7raw_vec12handle_error",
    "panic_in_cleanup": "4core9panicking16panic_in_cleanup",
    "do_reserve_and_handle": "RawVecInner$LT$A$GT$7reserve21do_reserve_and_handle",
}
MARKERS = ("4core4iter8adapters11try_process", "spec_from_iter..SpecFromIter", "Iterator$GT$8try_fold")


def read(image, va, length):
    pos = image.offset(va)
    return image.blob[pos:pos+length]


def layout(fold):
    # The loads in the two registered folds discriminate the source symbol graph.
    require(fold[0x3b:0x3f] == bytes.fromhex("498bb424") and
            fold[0x50:0x54] == bytes.fromhex("498b8424"), "book loads")
    books = struct.unpack_from("<I", fold, 0x54)[0] - 8
    require(books in PATHS and struct.unpack_from("<I", fold, 0x3f)[0] == books + 16, "books offset")
    return books


def build():
    functions = {}
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as tmp:
        env = dict(os.environ, RUSTFLAGS="-C link-arg=-Wl,--unresolved-symbols=ignore-all")
        subprocess.run(["cargo", "+1.95.0", "rustc", "--quiet", "--offline", "--locked", "--release",
                        "--target-dir", tmp, "--", "--emit=obj", "-Csave-temps"], cwd=HERE, env=env, check=True)
        for obj in (Path(tmp) / "release/deps").glob("spot_collect.spot_collect.*.rcgu.o"):
            elf = ELFFile(io.BytesIO(obj.read_bytes()))
            for section in elf.iter_sections():
                if not section.name.startswith(".text.") or not any(m in section.name for m in MARKERS):
                    continue
                name = section.name[6:]
                rela = elf.get_section_by_name(".rela" + section.name)
                symbols = elf.get_section(rela["sh_link"])
                require(elf.get_section(rela["sh_info"]).name == section.name and name not in functions,
                        "object function")
                fields = [(r["r_offset"], r["r_info_type"], r["r_addend"], symbols.get_symbol(r["r_info_sym"]).name)
                          for r in rela.iter_relocations()]
                functions[name] = (section.data(), fields)
    # Resolve each actual Rust relocation symbol before assigning a target.
    chains = {}
    for name, (_, fields) in functions.items():
        if MARKERS[0] not in name:
            continue
        vector = fields[0][3]
        require(MARKERS[1] in vector, "vector symbol")
        fold = functions[vector][1][0][3]
        require(MARKERS[2] in fold and "adapters..map..Map" in fold, "map symbol")
        books = layout(functions[fold][0])
        require(books not in chains, "duplicate layout")
        chains[books] = {"try_process": name, "SpecFromIter": vector, "try_fold": fold}
    require(chains.keys() == PATHS.keys() and len(functions) == 6, "missing or extra functions")
    return functions, chains


def imports(image):
    got = image.named[".got"]
    for slot, va in GOT.values():
        require(got["address"] <= slot <= got["address"] + got["size"] - 8 and
                image.relative()[slot] == va, "GOT destination")
        image.exact_fde(va)
    for name, va in DIRECT.items():
        if name != "_Unwind_Resume":
            image.exact_fde(va)
    # Unwind is an import. Follow the actual PLT jump to its JUMP_SLOT.
    va = DIRECT["_Unwind_Resume"]
    stub = read(image, va, 6)
    slot = va + 6 + struct.unpack_from("<i", stub, 2)[0]
    require(stub[:2] == b"\xff\x25" and slot == 0x64ee178, "PLT jump")
    elf = ELFFile(io.BytesIO(image.blob))
    require(elf.get_section_by_name(".got.plt")["sh_addr"] <= slot <
            elf.get_section_by_name(".got.plt")["sh_addr"] + elf.get_section_by_name(".got.plt")["sh_size"],
            "GOT PLT range")
    rel = elf.get_section_by_name(".rela.plt")
    r, = [r for r in rel.iter_relocations() if r["r_offset"] == slot]
    sym = elf.get_section(rel["sh_link"]).get_symbol(r["r_info_sym"])
    require((r["r_info_type"], r["r_addend"], sym.name, sym["st_shndx"]) ==
            (7, 0, "_Unwind_Resume", "SHN_UNDEF"), "unwind import")


def bind(role, va, body, fields, linked, symbols, destinations):
    require(len(body) == len(linked), "extent")
    masks, bindings = [], []
    for (off, kind, addend, name), (offset, key) in zip(fields, FIELDS[role], strict=True):
        require((off, kind, addend) == (offset, 9 if key in GOT else 4, -4), "RELA")
        if key in symbols:
            valid = name == symbols[key]
        elif key in SYMBOLS:
            valid = SYMBOLS[key] in name
        else:
            valid = name == key
        require(valid, "symbol")
        opcode = b"\xff\x15" if kind == 9 else b"\xe8"
        require(body[off-len(opcode):off+4] == opcode + bytes(4), "source call")
        dest = va + off + 4 + struct.unpack_from("<i", linked, off)[0]
        require(dest == destinations[key], "destination")
        masks.append(dict(offset=off, kind=kind, width=4, addend=addend))
        bindings.append(dict(offset=off, role=key, symbol=name, destination=hex(dest)))
    metrics = compare(body, linked, masks)
    require(metrics["relocation_qualified"], "instructions")
    return masks, bindings, metrics


def reject(reason, *args):
    try:
        bind(*args)
    except ValueError as exc:
        require(str(exc) == reason, f"unexpected rejection {exc}")
        return
    raise ValueError(f"accepted corruption: {reason}")


def archived(proof):
    # Cargo path identities influence only these Rust hashes and LLVM suffixes.
    # Compare complete symbols within a build and across both clean builds first.
    # Retain the original symbols in bindings.json for audit across checkouts.
    for record in proof["records"]:
        for binding in record["bindings"]:
            name = binding["symbol"]
            if name.startswith("_ZN"):
                binding["symbol"] = re.sub(r"17h[0-9a-f]{16}E(?:\.llvm\.[0-9]+)?$", "", name)
    return proof


def main(save):
    image = load_image(expected=SHA)
    print(HERE.name, "node115", SHA)
    print(subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True).strip(), "pyelftools", elftools.__version__)
    imports(image)
    (ROOT / "work").mkdir(exist_ok=True)
    funcs, chains = build()
    require((funcs, chains) == build(), "two clean builds")
    print("Two clean Cargo builds agree. GOT bindings", GOT, "_Unwind_Resume via 0x64ee178")
    records, rebuilt = [], b""
    for books, (caller, site, tp, vec, fold) in PATHS.items():
        require(image.exact_fde(caller) == (caller, caller+2935) and image.fde(site)[0] == caller,
                "caller extent")
        require(read(image, site, 16) == b"\xe8" + struct.pack("<i", tp-site-5) +
                bytes.fromhex("0fb76c247081fda2010000"), "caller and 0x1a2 check")
        require(image.exact_fde(fold) == (fold, fold+380) and layout(read(image, fold, 380)) == books,
                "target fold layout")
        symbols = chains[books]
        other = next(chain for k, chain in chains.items() if k != books)
        other_path = next(path for k, path in PATHS.items() if k != books)
        dest = dict(DIRECT, SpecFromIter=vec, try_fold=fold, **{k: v[0] for k, v in GOT.items()})
        print(f"books +{books:#x}, site {site:#x} -> {tp:#x} -> {vec:#x} -> {fold:#x}")
        for role, va, size, dep in [("try_process", tp, 250, "rust-core"), ("SpecFromIter", vec, 402, "rust-alloc")]:
            require(image.exact_fde(va) == (va, va+size), "target FDE")
            linked = read(image, va, size)
            body, fields = funcs[symbols[role]]
            masks, bindings, metrics = bind(role, va, body, fields, linked, symbols, dest)
            operands = {i for off, *_ in fields for i in range(off, off+4)}
            for i in range(size):
                bad = bytearray(linked)
                bad[i] ^= 1
                reject("destination" if i in operands else "instructions", role, va, body, fields, bad, symbols, dest)
            swaps = 0
            for i, (off, kind, addend, _) in enumerate(fields):
                key = FIELDS[role][i][1]
                renamed = fields.copy()
                renamed[i] = off, kind, addend, other.get(key, "other")
                reject("symbol", role, va, body, renamed, linked, symbols, dest)
                if key in other:
                    bad = bytearray(linked)
                    twin = other_path[3 if key == "SpecFromIter" else 4]
                    struct.pack_into("<i", bad, off, twin-va-off-4)
                    reject("destination", role, va, body, fields, bad, symbols, dest)
                    swaps += 1
            print(dep, role, hex(va), metrics)
            print("Rejected", size, "byte flips,", len(fields), "symbol changes,", swaps, "twin redirects")
            records.append(dict(start=va, end=va+size, dependency=dep, role=role, books=hex(books),
                                caller_site=hex(site if va == tp else tp+0x37), source_offset=len(rebuilt),
                                source_body_sha256=digest(body), target_body_sha256=digest(linked),
                                target_hex=linked.hex(), relocations=masks, bindings=bindings, comparison=metrics))
            rebuilt += body
    proof = dict(target_sha256=SHA, got=GOT, unwind_slot="0x64ee178", records=records)
    for name, data in [("bindings.json", json.dumps(proof, indent=2)), ("rebuilt.hex", rebuilt.hex())]:
        if save:
            (HERE / name).write_text(data + "\n")
        saved = (HERE / name).read_text()
        if name == "bindings.json":
            require(archived(json.loads(saved)) == archived(json.loads(data)), "archived bindings")
        else:
            require(saved == data + "\n", "archive " + name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--save", action="store_true")
    main(parser.parse_args().save)
