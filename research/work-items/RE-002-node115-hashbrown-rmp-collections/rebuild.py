"""Compare complete compiler outputs to node #115 with separate raw and relocation-qualified results."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import struct
import subprocess
from tempfile import TemporaryDirectory
import sys

from elftools.elf.elffile import ELFFile

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
sys.path.insert(0, str(ROOT / "tools"))
from fde_extents import fde_extents
from byte_progress import compare

TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PRIOR = "RE-001-node115-wave20-unattributed-a-census"
INPUTS = {
    "Cargo.toml": "da9414d3e40ed6533d009486d6507a9300a5ee1e5b4fea8776a9b83788eb7e27",
    "Cargo.lock": "96e816e7114a7b693aa570896fdd72edcf5f09924e0a4b8b16064d1b8ceb6557",
    "src/main.rs": "9c1811750902c333b62b493b59becc341d6d0aea678235867b2c24d684735557",
}
HSE = "RE-002-i3929-harness-same-extent-"
ARCHIVES = {
    "wave3": ("49bde577b926c9d01e93618c215151f39ba18bcd38e27ac061eb4397ed72f2ed",
              "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8",
              (28, 158, 162, 163, 166, 170, 172, 174, 175, 176, 177, 178)),
    "wave2": ("b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
              "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2", (495,)),
    "census": ("01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
               "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
               (1358, 1359, 1360, 1366, 1371, 1379, 1381, 1385, 1389, 1393, 1398, 1408, 1411, 1414)),
}
OTHER_INPUTS = {
    "thinlto_sv2": {
        "Cargo.toml": "2dbe2d279e78085cf25e29d563b09d35fcad73de29025ff0405d95ca81e4cfbb",
        "Cargo.lock": "cc32fa6f79c41c83cb177e2794d2faea7c64c2170b718123bc924089fc34eadc",
        "src/main.rs": "7ce2b0d31785c14a53242e6f8f28c08fe56ee53e217bc0c241e0cc4855477dd3",
    },
    "w5_alloc_collections": {
        "Cargo.toml": "45c2f6aa2d6850897c0367e74e61cb388c9a28642514ef26f3100b72808ca583",
        "Cargo.lock": "1c5854a3983ffe830a2ae12d8d7b7e5efd62830c505488dd7b5940340b8dbc48",
        "src/main.rs": "06b14410eb1a90eb23f340a4e58f53d0f15c29bbaf14af01d1487d0afb6a55b5",
    },
}
INDEXMAP = {
    "modern": ("2.14.2", "208a79726e4ab678", (2, 4)),
    "early": ("2.5.0", "3d4f84f006ea2e6f", (2, 4, 8)),
    "collections": ("2.7.1", "aefbf74da01123df", (2, 4, 8)),
}
IO = "drop_in_place$LT$std..io..error..Error$GT$"
RESULT = "drop_in_place$LT$core..result..Result$LT$"


def digest(data):
    return sha256(data).hexdigest()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def objects(root, collections, family, count, config):
    deps = root / "x86_64-unknown-linux-gnu/release/deps"
    extra = collections / "x86_64-unknown-linux-gnu/release/deps"
    version, variant, _ = INDEXMAP[family]
    idx = extra if family == "collections" else deps
    info = (idx / f"indexmap-{variant}.d").read_bytes()
    require(f"indexmap-{version}/src/lib.rs".encode() in info, "indexed release")
    if family == "collections":
        require(b"hashbrown-0.15.2/src/lib.rs" in (extra / "hashbrown-bcebf8dcded29d6d.d").read_bytes(),
                "collections hashbrown")
    with TemporaryDirectory() as out:
        cmd = ["rustc", "+1.95.0", "--cfg", config, "--crate-name", "result_probe", "--edition", "2021",
               "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3", "-C", "overflow-checks=yes",
               "-C", f"codegen-units={count}", "--emit=obj", "-C", "lto=thin", "-C", "save-temps",
               "--out-dir", out, "-L", f"dependency={deps}", "-L", f"dependency={root}/release/deps"]
        if family == "collections":
            cmd.extend(["-L", f"dependency={extra}", "-L", f"dependency={collections}/release/deps"])
        cmd.extend(["--extern", f"indexmap={idx}/libindexmap-{variant}.rlib"])
        for name, version, suffix in [("bytes", "1.11.1", "d261ede992934e1d"),
                                      ("serde", "1.0.217", "ec939fb3fa30a95f"),
                                      ("rmp_serde", "1.3.0", "7de8bb6ba8a5a0d0"),
                                      ("tikv_jemallocator", "0.6.0", "25c9d07a6f09e7d1")]:
            info = (deps / f"{name}-{suffix}.d").read_bytes()
            release = f"{name.replace('_', '-')}-{version}/src/lib.rs"
            require(release.encode() in info, release)
            cmd.extend(["--extern", f"{name}={deps}/lib{name}-{suffix}.rlib"])
        subprocess.run(cmd + ["probe.rs"], check=True, cwd=PACKET)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def extract(files):
    units = {name: ELFFile(BytesIO(raw)) for name, raw in files.items()}

    def location(label):
        (obj, item), = [(obj, s) for obj in units.values()
                        for s in obj.get_section_by_name(".symtab").get_symbol_by_name(label) or []
                        if isinstance(s["st_shndx"], int)]
        dat = obj.get_section(item["st_shndx"]).data()
        rel, = [section for section in obj.iter_sections() if section["sh_type"] == "SHT_RELA"
                and section["sh_info"] == item["st_shndx"]]
        r, = rel.iter_relocations()
        require(len(dat) == 24 and dat[:8] == bytes(8) and
                (r["r_info_type"], r["r_offset"], r["r_addend"]) == (1, 0, 0), "location record")
        file = obj.get_section_by_name(".symtab").get_symbol(r["r_info_sym"])
        path = obj.get_section(file["st_shndx"]).data()[file["st_value"]:]
        path = path[:file["st_size"] or len(path)]
        size, line, col = struct.unpack_from("<QII", dat, 8)
        require(path.endswith(b"/src/raw/mod.rs\0") and len(path) == size+1, "raw table path")
        return dict(file_suffix=path[path.rindex(b"/hashbrown-")+1:-1].decode(), path_bytes=size,
                    path_sha256=digest(path), line=line, column=col)

    for name, obj in units.items():
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "Rust object")
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        sym = obj.get_section_by_name(".symtab")
        rels = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for s in sym.iter_symbols():
            ix = s["st_shndx"]
            if not isinstance(ix, int) or s["st_info"]["type"] != "STT_FUNC":
                continue
            is_result = RESULT in s.name and "rmp_serde..decode..Error" in s.name
            payload = "drop_in_place$LT$serde..__private..de..content..Content$GT$" in s.name or (
                "BTreeMap" in s.name and "Drop$GT$4drop" in s.name)
            if not (is_result or IO in s.name or payload):
                continue
            sec = obj.get_section(ix)
            code = sec.data()
            require(sec["sh_flags"] & 4 and not s["st_value"] and s["st_size"] == len(code), "whole body")
            fields, switch, destinations = [], [], {}
            for r in rels[ix].iter_relocations():
                k, kind = r["r_offset"], r["r_info_type"]
                ref = sym.get_symbol(r["r_info_sym"])
                j = ref["st_shndx"]
                target = obj.get_section(j) if isinstance(j, int) else None
                label = ref.name or target.name
                require(r["r_addend"] == -4 and code[k:k+4] == bytes(4) and kind in (2, 4, 9),
                        "unplaced PC-relative field")
                fields.append(dict(offset=k, width=4, kind=kind, addend=-4, symbol=label))
                if is_result and kind == 2 and label.startswith(".rodata.") and target.data_size == 28:
                    require(target.data() == bytes(28) and not switch, "unplaced seven-way table")
                    for entry in rels[j].iter_relocations():
                        pos = entry["r_offset"]
                        dst = sym.get_symbol(entry["r_info_sym"])
                        require(pos == 4*len(switch) and entry["r_info_type"] == 2 and
                                dst["st_shndx"] == ix and not dst["st_value"], "table PC32 entry")
                        switch.append(entry["r_addend"] - pos)
                elif kind == 2 and is_result and label.startswith("anon.") and len(code) in (262, 264):
                    destinations[str(k)] = location(label)
                elif target and target["sh_flags"] & 4:
                    destinations[str(k)] = dict(sha256=digest(target.data()), bytes=target.data_size)
            yield code, dict(object=name, symbol=s.name, bytes=len(code), sha256=digest(code),
                             relocations=fields, switch=switch, local_targets=destinations)


def build(args):
    for file, pin in INPUTS.items():
        path = args.prior / PRIOR / "harness/thinlto_sv1" / file
        require(digest(path.read_bytes()) == pin, "Wave 20 inputs")
    rustc = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True)
    require(rustc.strip() == "rustc 1.95.0 (59807616e 2026-04-14)", "rustc version")
    for family, pins in OTHER_INPUTS.items():
        for file, pin in pins.items():
            path = args.prior / PRIOR / "harness" / family / file
            require(digest(path.read_bytes()) == pin, family)
    require(digest((PACKET / "probe.rs").read_bytes()) ==
            "528cc49eb38fedcc78360e8eae88add49c932a0bb1dd8053324c9d9999324959", "probe")
    manifests, programs = {}, {}
    for family, (_, _, units) in INDEXMAP.items():
        for n in units:
            for config in ("io", "vec", "rmp"):
                key = f"{family}-{n}-{config}"
                files = objects(args.target.resolve(), args.collections.resolve(), family, n, config)
                manifests[key] = {name: digest(code) for name, code in files.items()}
                programs[key] = list(extract(files))
    require(len(programs) == 24, "all profiles")
    print("compiled", len(programs), "profiles", sum(map(len, programs.values())), "functions")
    return manifests, programs


def priors(root):
    rows = {}
    for name, (bpin, cpin, indexes) in ARCHIVES.items():
        packet = HSE + name
        bodies = (root / packet / "bodies.bin").read_bytes()
        evidence = (root / packet / "census.json").read_bytes()
        require(digest(bodies) == bpin and digest(evidence) == cpin, "archived census")
        archive = json.loads(evidence)["records"]
        for index in indexes:
            r = archive[index]
            a, off, n = r["start"], r["source_offset"], r["source_body_len"]
            code = bodies[off:off+n]
            require(a not in rows and r["target"] == "node115" and r["dependency"] == "rust-core" and
                    r["end"] == a+n and not r["relocation_qualified"] and
                    digest(code) == r["source_body_sha256"] and RESULT in r["source_symbol"] and
                    "rmp_serde..decode..Error" in r["source_symbol"], "previous candidate")
            rows[a] = (packet, index, r, code)
    require(len(rows) == 27, "archived scope")
    return rows


def analyze(args):
    manifests, programs = build(args)
    previous = priors(args.prior)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    rel = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}
    jumps = {r["r_offset"]: elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
             for r in elf.get_section_by_name(".rela.plt").iter_relocations() if r["r_info_type"] == 7}

    def read(addr, n, section=".text"):
        sec = elf.get_section_by_name(section)
        require(sec["sh_addr"] <= addr and addr+n <= sec["sh_addr"]+sec["sh_size"], section)
        off = addr+sec["sh_offset"]-sec["sh_addr"]
        return image[off:off+n]

    def native(addr):
        return read(addr, frames[addr]["end"]-addr)

    def disp(addr, k):
        return addr+k+4+struct.unpack("<i", read(addr+k, 4))[0]

    def allocator(slot):
        require(slot == 0x64df4a0 and rel[slot] == 0x635de30, "jemalloc GOT")
        return dict(slot=slot, addend=rel[slot], target_sha256=digest(native(rel[slot])))

    def helper(profile, addr, label):
        candidates = []
        for code, meta in programs[profile]:
            if meta["symbol"].split(".llvm.")[0] != label.removeprefix(".text.").split(".llvm.")[0]:
                continue
            result = compare(code, native(addr), meta["relocations"]) if len(code) == len(native(addr)) else None
            proofs = []
            if result and result["relocation_qualified"]:
                for field in meta["relocations"]:
                    dest = disp(addr, field["offset"])
                    name = field["symbol"]
                    if field["kind"] == 9 and name == "_rjem_sdallocx":
                        proofs.append(allocator(dest))
                    else:
                        require(name == "_Unwind_Resume" and field["kind"] == 4, "helper unwind")
                        thunk = read(dest, 6, ".plt")
                        slot = dest+6+struct.unpack_from("<i", thunk, 2)[0]
                        require(thunk[:2] == b"\xff\x25" and jumps[slot] == name, "unwind import")
                        proofs.append(dict(plt=dest, slot=slot, symbol=name))
            candidates.append(dict(compiler=meta, comparison=result, references=proofs))
        require(sum(bool(c["references"]) for c in candidates) == 1, "one qualifying I/O helper")
        return dict(start=addr, bytes=len(native(addr)), target_body_sha256=digest(native(addr)), trials=candidates)

    helpers = {}

    def inspect(profile, addr, meta):
        refs = []
        kinds = Counter()
        for field in meta["relocations"]:
            off, name, kind = field["offset"], field["symbol"], field["kind"]
            dst = disp(addr, off)
            proof = dict(offset=off, destination=dst)
            if kind == 2 and name.startswith("anon."):
                require(dst in (0x647a820, 0x647a910), "hashbrown location")
                loc = meta["local_targets"][str(off)]
                size, line, col = struct.unpack("<QII", read(dst+8, 16, ".data.rel.ro"))
                native_path = read(rel[dst], size+1, ".rodata")
                require(native_path.endswith(b"/hashbrown-0.15.2/src/raw/mod.rs\0")
                        and native_path.endswith(b"/"+loc["file_suffix"].encode()+b"\0")
                        and (line, col) == (loc["line"], loc["column"]) and
                        digest(native_path) != loc["path_sha256"], "vendor suffix and line")
                proof.update(role="location", file=loc["file_suffix"], line=line, column=col,
                             source_length=loc["path_bytes"], target_length=size,
                             source_digest=loc["path_sha256"], target_digest=digest(native_path))
            elif kind == 2:
                require(name.startswith(".rodata.") and len(meta["switch"]) == 7, "switch field")
                words = read(dst, 28, ".rodata")
                expected = b"".join(struct.pack("<i", addr + x - dst) for x in meta["switch"])
                require(words == expected and all(0 <= x < meta["bytes"] for x in meta["switch"]), "switch arms")
                for j in range(len(words)):
                    changed = bytearray(words)
                    changed[j] ^= 1
                    require(changed != expected and digest(changed) != digest(words), "table corruption")
                proof.update(role="switch", sha256=digest(words), offsets=meta["switch"])
            elif kind == 9 and name == "_RNvNtNtCsgEmfK2I1SDS_4core9panicking11panic_const24panic_const_add_overflow":
                require(dst == 0x64df520 and rel[dst] == 0x1681da0, "overflow panic slot")
                proof.update(role="overflow", addend=rel[dst], target=digest(native(rel[dst])))
            elif kind == 4 and name == "_Unwind_Resume":
                thunk = read(dst, 6, ".plt")
                slot = dst+6+struct.unpack_from("<i", thunk, 2)[0]
                require(thunk[:2] == b"\xff\x25" and jumps[slot] == name, "unwind import")
                proof.update(role="unwind", slot=slot)
            elif kind == 9:
                require(name == "_rjem_sdallocx", "deallocation")
                proof.update(role="deallocate", got=allocator(dst))
            elif kind == 4 and IO in name:
                require(dst == (0x189e140 if addr == 0x187be30 else 0x3025e80), "I/O helper")
                if profile not in helpers:
                    helpers[profile] = helper(profile, dst, name)
                row = helpers[profile]
                require(row["start"] == dst and any(c["compiler"]["symbol"] == name.removeprefix(".text.")
                                                    for c in row["trials"]), "I/O identity")
                local = meta["local_targets"].get(str(off))
                proof.update(role="io", witness_profile=profile, local=local)
                if local:
                    require(any(x["compiler"]["sha256"] == local["sha256"] for x in row["trials"]), "local I/O")
                    proof["local_extent_agrees"] = local["bytes"] == row["bytes"]
            else:
                require(kind == 4 and dst in frames and meta["bytes"] in (71, 78), "payload")
                choices = []
                for code, extra in programs[profile]:
                    if extra["symbol"] == name.removeprefix(".text."):
                        score = compare(code, native(dst), extra["relocations"]) if len(code) == len(native(dst)) else None
                        choices.append(dict(compiler=extra, comparison=score))
                require(choices, "compiler payload")
                if dst == 0x302b780:
                    require("Content" in name and all(c["comparison"]["relocation_qualified"] for c in choices),
                            "Content destructor")
                else:
                    require(all(c["comparison"] is None for c in choices), "payload length miss")
                    if dst in (0x392d9f0, 0x392ea10, 0x392f8e0, 0x392ffe0):
                        require("BTreeMap" in name, "tree representative")
                    else:
                        require(dst in (0x189f8b0, 0x30277e0), "unresolved payload")
                proof.update(role="payload", bytes=len(native(dst)), sha256=digest(native(dst)), trials=choices)
            kinds[proof["role"]] += 1
            refs.append(proof)
        expected = Counter(switch=1, io=1)
        n = meta["bytes"]
        if n in (262, 264):
            expected.update(location=2, overflow=1, unwind=1, deallocate=3)
        elif n in (71, 78):
            expected.update(payload=1, deallocate=1)
        else:
            expected.update(deallocate={84: 1, 152: 2, 146: 2, 121: 3, 118: 3, 82: 2, 87: 2}[n])
        require(kinds == expected, "all references")
        return refs

    trials = ["start\tprofile\tfunctions\tsame_length\tbest_equal_nonfields\tqualified\tmatching_symbols"]
    records, bodies, pool = [], bytearray(), {}
    original = final = corrections = outside = fields = checked = 0
    for addr, (packet, index, old, before) in sorted(previous.items()):
        target = native(addr)
        require(len(target) == len(before) and digest(target) == old["target_body_sha256"], "complete native FDE")
        baseline = compare(before, target, old["relocations"])
        require(not baseline["relocation_qualified"] and baseline["raw_equal_bytes"] == old["raw_equal_bytes"]
                and baseline["equal_non_relocation_bytes"] == old["equal_non_relocation_bytes"], "original rejection")
        original += baseline["raw_equal_bytes"]
        corrections += len(baseline["non_relocation_difference_offsets"])
        profile = "collections-4-vec" if addr == 0x187be30 else "collections-4-rmp"
        choices = []
        for key, functions in programs.items():
            scores, hits = [], []
            for code, meta in functions:
                if len(code) != len(target) or RESULT not in meta["symbol"]:
                    continue
                score = compare(code, target, meta["relocations"])
                scores.append(score["equal_non_relocation_bytes"])
                if score["relocation_qualified"]:
                    if len(target) in (262, 264):
                        require(key.startswith("collections-"), "IndexMap version control")
                    hits.append(meta["symbol"])
                    if profile == key:
                        choices.append((code, meta, score))
            trials.append(f"{addr:#x}\t{key}\t{len(functions)}\t{len(scores)}\t{max(scores, default=0)}\t"
                          f"{len(hits)}\t" + ",".join(sorted(hits)))
        require(choices and len({item[0] for item in choices}) == 1, "single whole body")
        if addr in (0x30143f0, 0x301a540, 0x301a9d0, 0x301afc0):
            choices = [item for item in choices if "BTreeMap" in item[1]["symbol"]]
        code, meta, result = min(choices, key=lambda z: (len(z[1]["symbol"]), z[1]["symbol"], z[1]["object"]))
        refs = inspect(profile, addr, meta)
        rels = meta["relocations"]
        require([{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in rels] == old["relocations"],
                "no additional masks")
        require([i for i, (x, y) in enumerate(zip(code, before)) if x != y] ==
                baseline["non_relocation_difference_offsets"], "only non-field corrections")
        for f in rels:
            k = f["offset"]
            changed = bytearray(target)
            changed[k] ^= 1
            require(compare(code, changed, rels)["relocation_qualified"] and
                    addr+k+4+struct.unpack_from("<i", changed, k)[0] != disp(addr, k) and
                    digest(changed) != old["target_body_sha256"], "redirected field")
        covered = {k for f in rels for k in range(f["offset"], f["offset"]+4)}
        for pos in range(len(code)):
            changed = bytearray(code)
            changed[pos] ^= 1
            require(compare(changed, target, rels)["relocation_qualified"] == (pos in covered)
                    and digest(changed) != meta["sha256"], "mutation")
            checked += 1
        if code not in pool:
            pool[code] = len(bodies)
            bodies.extend(code)
        row = dict(id=old["id"], start=addr, end=frames[addr]["end"], fde=frames[addr]["fde"],
                   lsda=frames[addr]["lsda"], bytes=len(code), source_offset=pool[code],
                   source_body_sha256=meta["sha256"], target_body_sha256=digest(target), dependency="rust-core",
                   profile=profile, symbol=meta["symbol"], object=meta["object"], relocations=rels, references=refs,
                   comparison=result, prior_packet=packet, prior_index=index, previous=old, baseline=baseline)
        records.append(row)
        final += result["raw_equal_bytes"]
        outside += result["equal_non_relocation_bytes"]
        fields += len(rels)
        print(old["id"], len(code), "direct", baseline["raw_equal_bytes"], result["raw_equal_bytes"],
              "old misses", baseline["non_relocation_difference_offsets"])
    totals = (len(records), checked, original, final, corrections, outside, fields, len(pool), len(bodies))
    print("windows, bytes, prior, direct, corrected, outside, fields, distinct, pooled", totals)
    matrix = ("\n".join(trials)+"\n").encode()
    print("negative controls", checked, "compiler bytes", 28*len(records), "switch bytes", fields, "redirects")
    require(totals == (27, 4163, 3500, 3572, 72, 3527, 159, 19, 2996), "scope")
    require(digest(matrix) == "27540dc2ef1d643489432a47f7e720a47336dbdde1fb951ecab2e31bc792862f", "all trials")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  helpers=helpers, manifests=manifests)
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode(),
            "trials.tsv": matrix}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("collections", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)

