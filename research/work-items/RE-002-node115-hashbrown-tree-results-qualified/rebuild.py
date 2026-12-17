"""Compare unplaced Result and DedupSortedIter outputs against complete node #115 FDEs."""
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
BUILD = "RE-002-node115-thinlto-wave3-census/w3_matrix"
INPUTS = {
    FIRST+"/bodies.bin": "01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
    FIRST+"/census.json": "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
    HSE+"/bodies.bin": "b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
    HSE+"/census.json": "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
    BUILD+"/Cargo.toml": "f429c8700bc159827b526caec1e2961e8b7c0230d51211ef5abaeb11cfabfe10",
    BUILD+"/Cargo.lock": "898d3b0c71e4b2cbcb06622139537647d36530a01bcbd0fb474a2e10db714a59",
    BUILD+"/src/main.rs": "5d12c7adef93db9aa382d28236dda8b0390c67c478a7275cd7889b9e47e3a0ee",
}
PROBES = {"rows.rs": "628509feb044812b60b86ccc46ecbf9d9e743e356aafbae1d910c851f97d0a8b"}
MEMBERS = {
    "rmp_serde-11a3f3a1e387e0b4": "d2ab7ec8f4f07953d479d46bd9e20c8a16faa9a9bf8caad35760cdd4014bd21f",
    "serde_json-dece8fdc64caeec6": "3e783b7b5c4d04740fad9009d9b7212b93724df3ab692b81b02820243a7b3d74",
    "tikv_jemallocator-11ee95261cac9772": "dd1c987caa1391292a3d615a21299f8563b582b2cbc79ebe735da8b8c37a2a8c",
}
SIZES = {71, 187, 189}
PRIOR = {
    0x1c586b0, 0x1c5ae90, 0x1c5bc50, 0x300c4f0, 0x300ce80, 0x300ced0, 0x300e0f0, 0x300e140,
    0x300e340, 0x3010580, 0x30117d0, 0x3011820, 0x3012080, 0x3012500, 0x3013650, 0x30140e0,
    0x3015020, 0x3015570, 0x3016130, 0x3016180, 0x30178c0, 0x34a7c20, 0x34aa0a0, 0x34aacc0,
}
NEW = {0x4c30590}
EXCLUDED = {
    0x14a8330, 0x14a8750, 0x14a87f0, 0x14a8840, 0x1884c10, 0x1885720, 0x1885770, 0x1886b50,
    0x1886ba0, 0x1886ed0, 0x1888e40, 0x1889f20, 0x1889fe0, 0x188a8c0, 0x188ace0, 0x188bbd0,
    0x188c4b0, 0x188d4d0, 0x188da40, 0x188e400, 0x188e4c0, 0x188fb70, 0x1c59e30, 0x1c5a2f0,
    0x1c5a890, 0x1c5add0, 0x1c5b2c0, 0x1c5b450, 0x34a94f0, 0x4859610, 0x485a080, 0x485a0d0,
    0x485b4b0, 0x485b500, 0x485b700, 0x485d670, 0x485d6c0, 0x485e850, 0x485e910, 0x485f190,
    0x485f5b0, 0x4860500, 0x4860de0, 0x4861d80, 0x48622f0, 0x4862ce0, 0x4862da0, 0x4864380,
    0x4c2dc30, 0x4c2f5d0, 0x4c2f810, 0x4c2fee0, 0x4c304d0, 0x4c30850, 0x4c30910, 0x4c30a80,
    0x4c311b0,
}


def digest(data):
    return sha256(data).hexdigest()


def require(ok, message):
    if not ok:
        raise ValueError(message)


def compiler(deps, out, retain_io):
    out.mkdir(parents=True, exist_ok=False)
    flags = ["rustc", "+1.95.0", "--edition=2024", "-Copt-level=3", "-Coverflow-checks=yes",
             "-Ccodegen-units=16", "-Csymbol-mangling-version=v0", "-L", "dependency="+str(deps),
             "-L", "dependency="+str(deps.parents[2]/"release/deps"), "--out-dir", str(out),
             "--crate-name", "node115_tree", "-Clto=thin", "-Csave-temps"]
    for name, pin in MEMBERS.items():
        rlib = deps / ("lib"+name+".rlib")
        parts = subprocess.check_output(["ar", "t", rlib], text=True).splitlines()
        require(parts[0] == "lib.rmeta" and all(p.endswith(".o") for p in parts[1:]), "archive contents")
        require(digest(subprocess.check_output(["ar", "p", rlib, *parts[1:]])) == pin, "object members")
        flags.extend(("--extern", name.split("-")[0]+"="+str(rlib)))
    if retain_io:
        flags.extend(("--cfg", "retain_io"))
    subprocess.run(flags+["rows.rs"], cwd=PACKET, check=True)
    methods = []
    for path in sorted(out.glob("node115_tree.node115_tree.*.rcgu.o")):
        obj = ELFFile(BytesIO(path.read_bytes()))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "compiler object")
        table = obj.get_section_by_name(".symtab")
        relocs = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for sym in table.iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or sym["st_size"] not in SIZES:
                continue
            name = sym.name
            if "13drop_in_place" not in name or "11collections5btree" not in name:
                continue
            if "DedupSortedIter" in name:
                role = "dedup"
            elif "6result6Result" in name and "9rmp_serde6decode5Error" in name:
                role = "result"
            else:
                continue
            idx = sym["st_shndx"]
            sec = obj.get_section(idx)
            code = sec.data()
            require(not sym["st_value"] and sym["st_size"] == len(code) and sec["sh_flags"] & 4,
                    "complete compiler function")
            fields, symbols, slots = [], [], []
            for r in relocs[idx].iter_relocations():
                fn = table.get_symbol(r["r_info_sym"])
                symbols.append(fn.name or obj.get_section(fn["st_shndx"]).name)
                j = r["r_offset"]
                require(r["r_addend"] == -4 and code[j:j+4] == bytes(4), "unplaced field")
                kind = r["r_info_type"]
                fields.append(dict(offset=j, width=4, kind=kind, addend=-4))
                if kind == 2:
                    jt = fn["st_shndx"]
                    require(obj.get_section(jt).data() == bytes(28) and not slots, "jump table section")
                    for k, fix in enumerate(relocs[jt].iter_relocations()):
                        ref = table.get_symbol(fix["r_info_sym"])
                        require(ref["st_shndx"] == idx and not ref["st_value"] and fix["r_offset"] == 4*k
                                and fix["r_info_type"] == 2, "relative local branch")
                        slots.append(fix["r_addend"] - 4*k)
            require((len(fields), len(slots)) == ((4, 7) if role == "result" else (5, 0)), "field count")
            exc = obj.get_section_by_name(".gcc_except_table."+sym.name)
            methods.append((code, dict(member=path.name, symbol=name, role=role, bytes=len(code),
                                       sha256=digest(code), relocations=fields, symbols=symbols,
                                       exception_table=exc.data().hex() if exc else None,
                                       retain_io=retain_io, local_branches=slots)))
    require(methods, "destructor projections")
    return sorted(methods, key=lambda m: m[1]["symbol"])


def references(native, v, source, frames, got, obj):
    fields, symbols = source["relocations"], source["symbols"]
    if len(native) == 71:
        roles = ("BTreeMap", ".rodata.", "2io5error5Error", "_rjem_sdallocx")
        kinds = [4, 2, 4, 9]
    elif len(native) == 187:
        roles = (".rodata.", "2io5error5Error", "_rjem_sdallocx", "dying_next")
        kinds = [2, 4, 9, 4]
    else:
        roles = ("8IntoIter", "dying_next", "BTreeMap", "_Unwind_Resume", "panic_in_cleanup")
        kinds = [4, 4, 4, 4, 9]
    require([r["kind"] for r in fields] == kinds and all(role in sym for role, sym in zip(roles, symbols)),
            "call encodings or identities "+hex(v))
    observed = []
    for role, field in zip(roles, fields):
        j = field["offset"]
        q = v+j+4+struct.unpack_from("<i", native, j)[0]
        dest, slot = q, None
        if field["kind"] == 4:
            require(native[j-1] == (0xe9 if len(native) == 71 or role == "2io5error5Error" else 0xe8),
                    "direct branch")
        elif field["kind"] == 9:
            op = b"\xff\x25" if role == "_rjem_sdallocx" else b"\xff\x15"
            require(native[j-2:j] == op and q in got, "indirect branch")
            dest, slot = got[q], q
        else:
            ro = obj.get_section_by_name(".rodata")
            require(native[j-3:j] == b"\x48\x8d\x0d" and ro["sh_addr"] <= q <= ro["sh_addr"]+ro["sh_size"]-28,
                    "jump table")
            rel = struct.unpack_from("<7i", ro.data(), q-ro["sh_addr"])
            offsets = [q+d-v for d in rel]
            require(all(0 <= k < len(native) for k in offsets) and offsets == source["local_branches"],
                    "seven local jump destinations")
            observed.append(dict(offset=j, role="local jump table", address=q, destinations=offsets))
            continue
        if role == "_Unwind_Resume":
            plt = obj.get_section_by_name(".plt")
            require(plt["sh_addr"] <= dest < plt["sh_addr"]+plt["sh_size"], "unwind PLT")
        else:
            require(dest in frames, "FDE destination "+hex(dest))
        observed.append(dict(offset=j, role=role, slot=slot, destination=dest))
    return observed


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
    methods = compiler(deps, args.build.resolve()/"direct", True)
    methods += compiler(deps, args.build.resolve()/"wrapper", False)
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
    require(len(methods) == 56 and sum(m["same_extent"] for _, m in methods) == 12636,
            "full compiler matrix")
    for _, source in methods:
        if source["role"] == "result":
            offsets = [41, 42] if source["bytes"] == 71 else [101, 102]
            expected = [] if source["retain_io"] else offsets
            require(all(s["comparison"]["non_relocation_difference_offsets"] == expected
                        for s in source["selected_scores"]), "alternate io::Error control")
    refs = calls(text, PRIOR | NEW, frames)
    blob, records = bytearray(), []
    for v in sorted(PRIOR | NEW):
        f = frames[v]
        n = f["end"]-v
        role = "dedup" if n == 189 else "result"
        indices = [i for i in winners[v] if methods[i][1]["role"] == role]
        require(indices and refs[v], "compiler role and callers "+hex(v))
        code, source = methods[indices[0]]
        rels = source["relocations"]
        require(all(methods[i][0] == code and methods[i][1]["exception_table"] == source["exception_table"]
                    and methods[i][1]["local_branches"] == source["local_branches"]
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
                   observed=references(native, v, source, frames, got, obj))
        row.update(role=role, calls=refs[v])
        dependency = "rust-core" if role == "result" else "rust-alloc"
        if v in NEW:
            identifier = "node115-tree-results-qualified-"+format(v, "x")
        else:
            bucket = FIRST if n == 71 else HSE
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
    require(len(records) == 25 and len(blob) == 3181 and
            sum(len(r["relocations"]) for r in records) == 107, "extent or field count")
    require(sum(r["comparison"]["raw_equal_bytes"] for r in records) == 2813 and
            sum(r["comparison"]["equal_non_relocation_bytes"] for r in records) == 2753,
            "observed matches")
    report = dict(target_sha256=TARGET, inputs=INPUTS, probes=PROBES, object_members_sha256=MEMBERS,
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
    print(TARGET, "25 FDEs 2753/2753 outside 107 unplaced fields, 24 prior negatives, 0 raw-equal windows")
