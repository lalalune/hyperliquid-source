"""Compare unplaced BTreeMap compiler outputs against complete node #115 FDEs."""
import argparse
from bisect import bisect_right
from collections import defaultdict
import re

import capstone
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import subprocess
import struct
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare
from fde_extents import fde_extents

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
FIRST = "RE-002-i3929-harness-same-extent-census"
HSE = "RE-002-i3929-harness-same-extent-wave2"
BUILD = "RE-002-node115-thinlto-wave2-census/w2b"
INPUTS = {
    FIRST+"/bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
    FIRST+"/census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    HSE+"/bodies.bin": "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
    HSE+"/census.json": "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
    BUILD+"/Cargo.toml": "b4b68e2e594ee88e14e7775ddcabcc2fd83d64fa45f8d6e5d47570de6b944463",
    BUILD+"/Cargo.lock": "43169298e1e24882dc36e5a5bb11e35e3026334ada8122cd64d75defeba3b3d7",
    BUILD+"/src/main.rs": "0d08822f213a6c1e7043fc16a1088b0b0f5e9921ea8ef3966e1a004aea4c0728",
}
PROBES = {
    "rows.rs": "aff2fefd0a52c74d9850387a4c3d0e52d54b95aa74b2b71b90d07766ecba61da",
}
ALLOC = "90359a4fcd99fa341c78e50a90a50ce3c261e28b52e321eb7ebe7daad49bda58"
SIZES = {93, 98, 101, 118, 123, 126, 128, 146, 164, 201, 206, 209}
PRIOR = {
    0x2431ed0, 0x2432130, 0x24336c0, 0x2433bf0, 0x2433ef0, 0x2433f60, 0x24350f0,
    0x24356c0, 0x2435720, 0x2435780, 0x24357e0, 0x2435840, 0x24358a0, 0x2436330,
    0x24365b0, 0x2436610, 0x2470560, 0x24751d0, 0x2475fb0, 0x247b3b0, 0x247d530,
    0x247dcd0, 0x24808e0, 0x2480ab0, 0x2480d40, 0x2480e50, 0x24817d0, 0x24833b0,
    0x2484070, 0x38f2200, 0x38f3200, 0x38f5060, 0x38f5520, 0x38f5580, 0x38f5ab0,
    0x38f5e90, 0x3931ce0, 0x3937ca0, 0x393ba00, 0x393dba0, 0x393e2b0, 0x393e350,
    0x393fe60,
}
NEW = {
    0x24352b0, 0x2481e80, 0x51bb160, 0x51bb4a0, 0x51bd170, 0x51bdc50, 0x51be520,
    0x51beeb0, 0x51bf800, 0x51bfd50, 0x51bfdb0, 0x51bfe10, 0x51bfe70, 0x51bfed0,
    0x51bff30, 0x51c09c0, 0x51c0c40, 0x52511e0, 0x52533d0, 0x5255090,
}
EXCLUDED = {
    0x24344c0, 0x2434820, 0x2435900, 0x2436390, 0x2436400, 0x24368d0, 0x246df60,
    0x246eb60, 0x246f2a0, 0x246f650, 0x2472a10, 0x2472c70, 0x2475c20, 0x2475ee0,
    0x2476080, 0x24772a0, 0x2478840, 0x247c020, 0x247c7a0, 0x247ca00, 0x247cba0,
    0x247cd40, 0x38f42c0, 0x38f5c50, 0x38f5e10, 0x38f6170, 0x392ed60, 0x3930790,
    0x3931db0, 0x3932c30, 0x3934410, 0x3936780, 0x3937070, 0x3937e90, 0x393ba80,
    0x51b04c0, 0x51b7850, 0x51bafc0, 0x51bb510, 0x51bbb50, 0x51bbc50, 0x51bc270,
    0x51bc760, 0x51bcd00, 0x51bdcb0, 0x51be450, 0x51be5e0, 0x51be7c0, 0x51bf0b0,
    0x51bf8b0, 0x51bff90, 0x51c0a20, 0x51c0a90, 0x51c0ca0, 0x51c0f60, 0x52446a0,
    0x5245be0, 0x5246900, 0x5247b50, 0x5248150, 0x5248e70, 0x5248f40, 0x5249b90,
    0x524c040, 0x524c170, 0x524c240, 0x524c4d0, 0x524c6b0, 0x524d630, 0x524db80,
    0x524dfb0, 0x524e080, 0x524e250, 0x5250060, 0x5255360,
}

def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(deps, out):
    alloc = deps/"libtikv_jemallocator-cec447e67985f2de.rlib"
    require(digest(alloc.read_bytes()) == ALLOC, "Wave 2 allocator")
    out.mkdir(parents=True, exist_ok=False)
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
             "--out-dir", str(out)]
    subprocess.run(flags+["--crate-name", "node115_tree", "-Clto=thin", "-Csave-temps", "--extern",
                          "tikv_jemallocator="+str(alloc), "rows.rs"], cwd=PACKET, check=True)
    methods = []
    for path in sorted(out.glob("node115_tree.node115_tree.*.rcgu.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
        table = obj.get_section_by_name(".symtab")
        for sym in table.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] not in SIZES:
                continue
            name = sym.name
            if "11collections5btree3map" not in name:
                continue
            if "9DropGuard" in name and "13drop_in_place" in name:
                role = "guard"
            elif "4Drop4drop" in name:
                role = "iterator" if "8IntoIter" in name else "map"
            else:
                continue
            idx = sym["st_shndx"]
            sec = obj.get_section(idx)
            code = sec.data()
            require(not sym["st_value"] and sym["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "complete compiler function")
            rel, = [r for r in obj.iter_sections() if r["sh_type"] in ("SHT_RELA", "SHT_REL")
                    and r["sh_info"] == idx]
            fields, symbols = [], []
            for r in rel.iter_relocations():
                fn = table.get_symbol(r["r_info_sym"])
                symbols.append(fn.name or obj.get_section(fn["st_shndx"]).name)
                j = r["r_offset"]
                require(r["r_addend"] == -4 and code[j:j+4] == bytes(4), "unplaced call field")
                fields.append(dict(offset=j, width=4, kind=r["r_info_type"], addend=-4))
            require(len(fields) in (3, 4, 6) and all(r["kind"] in (4, 9) for r in fields), "field kinds")
            exc = obj.get_section_by_name(".gcc_except_table."+sym.name)
            methods.append((code, dict(member=path.name, symbol=name, role=role, bytes=len(code),
                                       sha256=digest(code), relocations=fields, symbols=symbols,
                                       exception_table=exc.data().hex() if exc else None)))
    require(methods, "destructor projections")
    return sorted(methods, key=lambda m: m[1]["symbol"])


def references(native, v, source, frames, got, plt):
    fields, symbols = source["relocations"], source["symbols"]
    roles = ("10dying_next", "4Drop4drop", "10dying_next")
    kinds = [4, 4, 4]
    if len(fields) == 6:
        roles += ("9DropGuard", "_Unwind_Resume", "16panic_in_cleanup")
        kinds += [4, 4, 9]
    elif len(fields) == 4:
        roles = ("10dying_next", "_rjem_sdallocx", "4Drop4drop", "10dying_next")
        kinds = [4, 9, 4, 4]
    elif fields[1]["kind"] == 9:
        roles = ("10dying_next", "_rjem_sdallocx", "10dying_next")
        kinds = [4, 9, 4]
    require([r["kind"] for r in fields] == kinds and all(role in sym for role, sym in zip(roles, symbols)),
            "call encodings or identities "+hex(v))
    references = []
    for role, field in zip(roles, fields):
        j = field["offset"]
        q = v+j+4+struct.unpack_from("<i", native, j)[0]
        if field["kind"] == 4:
            require(native[j-1] == 0xe8, "direct call")
            destination = q
            slot = None
        else:
            opcode = b"\xff\x15"
            if role == "_rjem_sdallocx":
                opcode = b"\x8b\x25" if len(fields) == 4 else b"\x8b\x3d"
            require(native[j-2:j] == opcode and q in got, "indirect reference")
            destination = got[q]
            slot = q
        if role == "_Unwind_Resume":
            require(plt["sh_addr"] <= destination < plt["sh_addr"]+plt["sh_size"], "unwind PLT")
        else:
            require(destination in frames, "FDE destination")
        references.append(dict(offset=j, role=role, slot=slot, destination=destination))
    cursor, repeat = [r for r in references if r["role"] == "10dying_next"]
    require(cursor["destination"] == repeat["destination"], "repeated dying_next")
    return references


def calls(text, starts, frames):
    data = text.data()
    base = text["sh_addr"]
    order = sorted(frames)
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    refs = defaultdict(list)
    for m in re.finditer(rb"[\xe8\xe9]", data):
        if m.end()+4 > len(data):
            continue
        destination = base+m.end()+4+struct.unpack_from("<i", data, m.end())[0]
        if destination not in starts:
            continue
        site = base+m.start()
        caller = order[bisect_right(order, site)-1]
        end = frames[caller]["end"]
        if not caller <= site < end:
            continue
        body = data[caller-base:end-base]
        for addr, size, mnemonic, _ in md.disasm_lite(body, caller):
            if addr > site:
                break
            if addr != site or size != 5 or mnemonic not in ("call", "jmp"):
                continue
            item = dict(caller=caller, site=site, instruction=mnemonic, caller_sha256=digest(body))
            refs[destination].append(item)
            break
    return refs


def results(args):
    for name, pin in PROBES.items():
        require(digest((PACKET/name).read_bytes()) == pin, "probe "+name)
    prior = {name: (args.prior/name).read_bytes() for name in INPUTS}
    require(all(digest(prior[p]) == pin for p, pin in INPUTS.items()), "earlier inputs")
    version = subprocess.check_output(["rustc", "+1.95.0", "-vV"], text=True)
    require("59807616e1fa2540724bfbac14d7976d7e4a3860" in version, "rustc")
    deps = args.target.resolve()/"x86_64-unknown-linux-gnu/release/deps"
    methods = compiler(deps, args.build.resolve())
    image = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    census = {p: json.loads(prior[p+"/census.json"]) for p in (FIRST, HSE)}
    require(digest(image) == TARGET and all(d["target_sha256"] == TARGET for d in census.values()), "target")
    obj = ELFFile(BytesIO(image))
    text = obj.get_section_by_name(".text")
    base = text["sh_offset"]-text["sh_addr"]
    exc = obj.get_section_by_name(".gcc_except_table")
    lsda_base = exc["sh_offset"]-exc["sh_addr"]
    frames = {r["start"]: r for r in fde_extents(image)[1] if r["section"] == ".text"}
    got = {q: dest for q, info, dest in struct.iter_unpack("<QQq", obj.get_section_by_name(".rela.dyn").data())
           if info == 8}
    candidates = bytearray()
    for code, info in methods:
        info.update(offset=len(candidates))
        candidates.extend(code)

    winners = {}
    for index, (code, source) in enumerate(methods):
        n, rels = len(code), source["relocations"]
        source.update(qualified=[], same_extent=0, selected_scores=[])
        for v, frame in sorted(frames.items()):
            if frame["end"] != v+n:
                continue
            source["same_extent"] += 1
            native = image[base+v:base+v+n]
            comp = compare(code, native, rels)
            if v in PRIOR | NEW:
                source["selected_scores"].append(dict(start=v, comparison=comp))
            if not comp["relocation_qualified"]:
                continue
            source["qualified"].append(v)
            winners.setdefault(v, []).append(index)
    require(winners.keys() == PRIOR | NEW | EXCLUDED, "same-extent proof "+str(
            sorted(hex(x) for x in winners.keys() ^ (PRIOR | NEW | EXCLUDED))))
    refs = calls(text, PRIOR | NEW, frames)
    blob, records = bytearray(), []
    for v in sorted(PRIOR | NEW):
        f = frames[v]
        n = f["end"]-v
        role = "guard" if n in (93, 98, 101, 128, 146, 164) else ("iterator" if n < 200 else "map")
        indices = [i for i in winners[v] if methods[i][1]["role"] == role]
        require(indices and refs[v], "compiler role and callers "+hex(v))
        code, source = methods[indices[0]]
        rels = source["relocations"]
        require(all(methods[i][0] == code and methods[i][1]["exception_table"] == source["exception_table"]
                    and methods[i][1]["relocations"] == rels for i in indices), "candidate agreement")
        if source["exception_table"]:
            table = bytes.fromhex(source["exception_table"])
            j = lsda_base+f["lsda"]
            require(exc["sh_offset"] <= j <= exc["sh_offset"]+exc["sh_size"]-len(table)
                    and image[j:j+len(table)] == table, "exception table")
        else:
            require(not f.get("lsda"), "unexpected exception table")
        native = image[base+v:base+v+n]
        comp = compare(code, native, rels)
        require(not comp["raw_equal"] and comp["relocation_qualified"] and comp["relocation_bytes"] == len(rels)*4,
                "qualified only")
        masks = {j for r in rels for j in range(r["offset"], r["offset"]+4)}
        for j in range(n):
            bad = bytearray(code)
            bad[j] ^= 1
            changed = compare(bytes(bad), native, rels)
            require(not changed["raw_equal"] and changed["relocation_qualified"] == (j in masks),
                    "byte control")
        for j in range(len(rels)):
            require(not compare(code, native, rels[:j]+rels[j+1:])["relocation_qualified"],
                    "deleted field control")
        row = dict(start=v, end=v+n, bytes=n, fde=f["fde"], lsda=f.get("lsda"), source_body_sha256=digest(code),
                   target_body_sha256=digest(native), compiler_indices=indices, comparison=comp, relocations=rels,
                   observed=references(native, v, source, frames, got, obj.get_section_by_name(".plt")))
        row.update(role=role, calls=refs[v])
        dependency = "rust-core" if role == "guard" else "rust-alloc"
        if v in NEW:
            identifier = "node115-tree-drops-qualified-"+format(v, "x")
        else:
            bucket = FIRST if n == 164 else HSE
            hse = census[bucket]
            (index, old), = [(j, r) for j, r in enumerate(hse["records"]) if r["start"] == v]
            k = old["source_offset"]
            archived = prior[bucket+"/bodies.bin"][k:k+n]
            previous = compare(archived, native, old["relocations"])
            require(digest(archived) == old["source_body_sha256"] and digest(native) == old["target_body_sha256"]
                    and not previous["relocation_qualified"] and previous["raw_equal_bytes"] == old["raw_equal_bytes"]
                    and previous["equal_non_relocation_bytes"] == old["equal_non_relocation_bytes"],
                    "prior negative")
            identifier = old["id"]
            require(old["dependency"] == dependency, "prior attribution")
            row.update(prior_packet=bucket, prior_index=index, prior_source_sha256=digest(archived), previous=previous)
        row.update(id=identifier, dependency=dependency, source_offset=len(blob))
        blob.extend(code)
        records.append(row)
    require(len(records) == 63 and len(blob) == 7627 and
            sum(len(r["relocations"]) for r in records) == 261, "extent or field count")
    report = dict(target_sha256=TARGET, inputs=INPUTS, probes=PROBES, allocator_sha256=ALLOC,
                  records=records, excluded=sorted(EXCLUDED), candidates=[info for _, info in methods],
                  candidates_sha256=digest(candidates), bodies_sha256=digest(blob))
    return {"bodies.bin": bytes(blob), "candidates.bin": bytes(candidates),
            "records.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode()}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("build", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in results(args).items():
        if args.output_dir:
            (args.output_dir/name).write_bytes(data)
        else:
            require((PACKET/name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)
    print(TARGET, "63 FDEs 6583/6583 outside 261 unplaced fields, 43 prior negatives, 0 raw-equal windows")
