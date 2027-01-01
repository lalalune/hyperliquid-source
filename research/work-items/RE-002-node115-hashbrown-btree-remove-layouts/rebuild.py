"""Compare complete compiler outputs to node #115 with separate raw and relocation-qualified results."""
import argparse
from collections import Counter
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
              "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8", (122, 125, 126, 127)),
}
PROBE = "44d3b1c40fe3a46d8963b2cd86b8171e792bce9d5b7f208f7c248ad34cc05be3"


def family(symbol):
    if "btree6remove" in symbol and "remove_leaf_kv17" in symbol:
        return "leaf"
    if "btree6remove" in symbol and "tracking17" in symbol:
        return "tracking"
    if "30OccupiedEntry" in symbol and ("remove_kv17" in symbol or "remove_entry17" in symbol):
        return "remove"


def digest(data):
    return sha256(data).hexdigest()


def require(test, reason):
    if not test:
        raise ValueError(reason)


def objects(root, path, count, config):
    deps = root / "x86_64-unknown-linux-gnu/release/deps"
    with TemporaryDirectory() as out:
        cmd = ["rustc", "+1.95.0", "--cfg", config, "--crate-name", "result_probe", "--edition", "2021",
               "--target", "x86_64-unknown-linux-gnu", "-C", "opt-level=3", "-C", "overflow-checks=yes",
               "-C", f"codegen-units={count}", "--emit=obj", "-C", "lto=thin", "-C", "save-temps",
               "--out-dir", out, "-L", f"dependency={deps}", "-L", f"dependency={root}/release/deps"]
        require(b"bytes-1.11.1/src/lib.rs" in (deps / "bytes-d261ede992934e1d.d").read_bytes(), "bytes")
        cmd.extend(["--extern", f"bytes={deps}/libbytes-d261ede992934e1d.rlib"])
        name = "tikv_jemallocator-25c9d07a6f09e7d1"
        require(b"tikv-jemallocator-0.6.0/src/lib.rs" in (deps / f"{name}.d").read_bytes(), name)
        cmd.extend(["--extern", f"tikv_jemallocator={deps}/lib{name}.rlib"])
        subprocess.run(cmd + ["probe.rs"], check=True, cwd=path)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def extract(files):
    units = {name: ELFFile(BytesIO(raw)) for name, raw in files.items()}
    symbols = {}
    data = {}

    def constant(file, section):
        owner = units[file]
        raw = section.data()
        if len(raw) == 33:
            require(raw == b"assertion failed: self.height > 0", "panic argument")
            return dict(kind="message", text=raw.decode(), sha256=digest(raw))
        require(len(raw) == 24 and raw[:8] == bytes(8), "unplaced source location")
        rel, = [r for r in owner.iter_sections() if r["sh_type"] == "SHT_RELA" and
                owner.get_section(r["sh_info"]).name == section.name]
        entry, = rel.iter_relocations()
        require((entry["r_offset"], entry["r_info_type"], entry["r_addend"]) == (0, 1, 0), "location R64")
        ref = owner.get_section_by_name(".symtab").get_symbol(entry["r_info_sym"])
        path = owner.get_section(ref["st_shndx"]).data()
        length, line, column = struct.unpack_from("<QII", raw, 8)
        require(path.endswith(b"\0") and len(path) == length+1 and path.startswith(
                b"/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860/library/alloc/src/collections/btree/"),
                "Rust 1.95 tree location")
        return dict(kind="location", path=path[:-1].decode(), path_sha256=digest(path),
                    line=line, column=column, record_sha256=digest(raw))

    for name, obj in units.items():
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if isinstance(s["st_shndx"], int) and s.name.startswith("anon."):
                data.setdefault(s.name, []).append((name, obj.get_section(s["st_shndx"])))
            if isinstance(s["st_shndx"], int) and s["st_info"]["type"] == "STT_FUNC":
                symbols.setdefault(s.name, []).append((name, obj.get_section(s["st_shndx"])))
    for name, obj in units.items():
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "Rust object")
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        sym = obj.get_section_by_name(".symtab")
        rels = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for s in sym.iter_symbols():
            ix = s["st_shndx"]
            if not isinstance(ix, int) or s["st_info"]["type"] != "STT_FUNC":
                continue
            if not family(s.name):
                continue
            sec = obj.get_section(ix)
            code = sec.data()
            require(sec["sh_flags"] & 4 and not s["st_value"] and s["st_size"] == len(code), "whole body")
            fields, targets = [], {}
            if ix not in rels:
                continue
            for r in rels[ix].iter_relocations():
                k, kind = r["r_offset"], r["r_info_type"]
                ref = sym.get_symbol(r["r_info_sym"])
                j = ref["st_shndx"]
                target = obj.get_section(j) if isinstance(j, int) else None
                label = ref.name or target.name
                require(r["r_addend"] == -4 and code[k:k+4] == bytes(4) and kind in (2, 4, 9),
                        "unplaced PC-relative field")
                if kind == 2 and family(s.name) == "remove":
                    if target is None:
                        (owner, item), = data[label]
                    else:
                        owner, item = name, target
                    targets[str(k)] = constant(owner, item)
                elif target and target["sh_flags"] & 4:
                    targets[str(k)] = dict(sha256=digest(target.data()), bytes=target.data_size)
                elif kind == 4 and label != "_Unwind_Resume":
                    found = symbols.get(label, [])
                    if len(found) == 1:
                        owner, item = found[0]
                        targets[str(k)] = dict(sha256=digest(item.data()), bytes=item.data_size, object=owner)
                fields.append(dict(offset=k, width=4, kind=kind, addend=-4, symbol=label))
            yield code, dict(object=name, symbol=s.name, bytes=len(code), sha256=digest(code),
                             relocations=fields, local_targets=targets)


def build(args):
    for file, pin in INPUTS.items():
        path = args.prior / PRIOR / "harness/thinlto_sv1" / file
        require(digest(path.read_bytes()) == pin, "Wave 20 inputs")
    rustc = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True)
    require(rustc.strip() == "rustc 1.95.0 (59807616e 2026-04-14)", "rustc version")
    manifests, programs = {}, {}
    require(digest((PACKET / "probe.rs").read_bytes()) == PROBE, "probe")
    for n in (2, 3, 4):
        for config in ("plain", "extra"):
            key = f"{n}-{config}"
            files = objects(args.target.resolve(), PACKET, n, config)
            manifests[key] = {name: digest(code) for name, code in files.items()}
            programs[key] = list(extract(files))
    require(len(programs) == 6, "all profiles")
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
            require(a not in rows and r["target"] == "node115" and
                    r["dependency"] == "rust-alloc" and
                    r["end"] == a+n and not r["relocation_qualified"] and
                    digest(code) == r["source_body_sha256"] and family(r["source_symbol"]), "previous candidate")
            rows[a] = (packet, index, r, code)
    require(len(rows) == 4, "archived scope")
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

    witnesses = {
        0x26dfaf0: ((0x1d604d0, 925), (0x26ad1e0, 115)),
        0x26e0340: ((0x1d5dbc0, 706), (0x26ac7b0, 276)),
        0x26e06a0: ((0x1d5fa50, 1017), (0x26b1e00, 210)),
        0x26e0f10: ((0x1d64900, 771), (0x26aabc0, 45)),
    }
    slots = {
        "_RNvNtCsgEmfK2I1SDS_4core6option13unwrap_failed": ("unwrap", 0x64df830, 0x1680c10),
        "_RNvNtCsgEmfK2I1SDS_4core9panicking5panic": ("panic", 0x64df730, 0x1680e60),
    }
    dynamic = {r["r_offset"]: elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}

    leaves = {0x26dfaf0: (0x1d5aa30, 3385), 0x26e0340: (0x1d5b770, 2694),
              0x26e06a0: (0x1d4cab0, 941), 0x26e0f10: (0x1d4a750, 678)}
    descendants = {}

    def child_trial(profile, addr, meta):
        edge, = [f for f in meta["relocations"] if family(f["symbol"]) == "tracking"]
        dst, n = witnesses[addr][0]
        k = edge["offset"]
        require(edge["kind"] == 4 and disp(addr, k) == dst and len(native(dst)) == n, "tracking child edge")
        label = edge["symbol"].removeprefix(".text.")
        (code, child), = [(b, c) for b, c in programs[profile] if c["symbol"] == label]
        local = meta["local_targets"][str(k)]
        require(local["sha256"] == child["sha256"] and local["bytes"] == len(code), "tracking identity")
        result = compare(code, native(dst), child["relocations"]) if len(code) == n else None
        key = f"{addr:x}/{profile}/{meta['symbol']}"
        refs = []
        if result and result["relocation_qualified"]:
            for f in child["relocations"]:
                pos = f["offset"]
                target = disp(dst, pos)
                name = f["symbol"]
                witness = dict(offset=pos, destination=target, name=name)
                if name == "memcpy":
                    require(f["kind"] == 9 and target == 0x64df508 and dynamic[target] == name, "tracking copy")
                else:
                    require(f["kind"] == 4 and family(name) == "leaf", "remove leaf")
                    require((target, len(native(target))) == leaves[addr], "leaf extent")
                refs.append(witness)
            require(sum(family(r["name"]) == "leaf" for r in refs) == 2, "two leaf calls")
        descendants[key] = dict(start=dst, bytes=n, target_sha256=digest(native(dst)), compiler=child,
                                comparison=result, references=refs)
        return bool(result and result["relocation_qualified"])

    def inspect(profile, addr, meta):
        refs = []
        kinds = Counter()
        for field in meta["relocations"]:
            off, name, kind = field["offset"], field["symbol"], field["kind"]
            dst = disp(addr, off)
            proof = dict(offset=off, destination=dst)
            if kind == 9 and name == "_rjem_sdallocx":
                proof.update(role="deallocate", got=allocator(dst))
            elif kind == 9 and name == "_RNvNtCsgEmfK2I1SDS_4core9panicking16panic_in_cleanup":
                require(dst == 0x64df4c0 and rel[dst] == 0x1680cab, "cleanup panic slot")
                proof.update(role="cleanup", addend=rel[dst], target=digest(native(rel[dst])))
            elif kind == 9 and name in slots:
                role, slot, target = slots[name]
                require(dst == slot and rel[dst] == target, "panic slot")
                proof.update(role=role, addend=target, target=digest(native(target)))
            elif kind == 9 and name == "memcpy":
                require(dst == 0x64df508 and dynamic[dst] == name, "memcpy import")
                proof.update(role="copy", symbol=name)
            elif kind == 2:
                source = meta["local_targets"][str(off)]
                if source["kind"] == "location":
                    require(dst in (0x64376d0, 0x641fb30), "source location")
                    raw = read(dst, 24, ".data.rel.ro")
                    require(digest(raw) == source["record_sha256"], "length and coordinates")
                    path = read(rel[dst], len(source["path"])+1, ".rodata")
                    require(digest(path) == source["path_sha256"] and path == source["path"].encode()+b"\0",
                            "exact path")
                    proof.update(role="location", source=source, path_address=rel[dst])
                else:
                    text = read(dst, 33, ".rodata")
                    require(dst == 0x5cd788 and digest(text) == source["sha256"], "panic literal")
                    proof.update(role="message", source=source)
            elif kind == 4 and name == "_Unwind_Resume":
                thunk = read(dst, 6, ".plt")
                slot = dst+6+struct.unpack_from("<i", thunk, 2)[0]
                require(thunk[:2] == b"\xff\x25" and jumps[slot] == name, "unwind import")
                proof.update(role="unwind", slot=slot)
            else:
                child = 1 if "drop_in_place" in name else 0
                require(kind == 4 and (child or "btree6remove" in name), "remove edge")
                require((dst, len(native(dst))) == witnesses[addr][child], "child FDE")
                local = meta["local_targets"].get(str(off))
                require(local and ((local["bytes"] == len(native(dst))) == (not child)), "child lengths")
                proof.update(role="drop" if child else "remove", target_bytes=len(native(dst)),
                             target_sha256=digest(native(dst)), local=local)
                if not child:
                    key = f"{addr:x}/{profile}/{meta['symbol']}"
                    item = descendants[key]
                    labels = {r["name"] for r in item["references"] if family(r["name"]) == "leaf"}
                    label, = labels
                    (code, leaf), = [(b, c) for b, c in programs[profile]
                                     if c["symbol"] == label.removeprefix(".text.")]
                    va, size = leaves[addr]
                    score = compare(code, native(va), leaf["relocations"]) if len(code) == size else None
                    require(bool(score and score["relocation_qualified"]) == (addr in (0x26dfaf0, 0x26e0340)),
                            "separate leaf results")
                    proof.update(tracking=key, leaf=dict(start=va, bytes=size, target_sha256=digest(native(va)),
                                                         compiler=leaf, comparison=score))
            kinds[proof["role"]] += 1
            refs.append(proof)
        expected = Counter(remove=1, deallocate=1, location=2, unwrap=1, message=1, panic=1,
                           drop=1, unwind=1, cleanup=1)
        if meta["bytes"] == 240:
            expected.update(copy=2)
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
        profile = "2-plain" if addr == 0x26e06a0 else "4-plain"
        choices = []
        for key, functions in programs.items():
            scores, hits = [], []
            for code, meta in functions:
                if len(code) != len(target) or family(meta["symbol"]) != family(old["source_symbol"]):
                    continue
                score = compare(code, target, meta["relocations"])
                scores.append(score["equal_non_relocation_bytes"])
                if score["relocation_qualified"]:
                    hits.append(meta["symbol"])
                    if profile == key:
                        choices.append((code, meta, score))
            trials.append(f"{addr:#x}\t{key}\t{len(functions)}\t{len(scores)}\t{max(scores, default=0)}\t"
                          f"{len(hits)}\t" + ",".join(sorted(hits)))
        require(choices and len({item[0] for item in choices}) == 1, "single whole body")
        supported = [item for item in choices if child_trial(profile, addr, item[1])]
        print(hex(addr), "supported", len(supported), "of", len(choices))
        require(supported, "qualified tracking child")
        code, meta, result = min(supported, key=lambda z: (len(z[1]["symbol"]), z[1]["symbol"], z[1]["object"]))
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
                   source_body_sha256=meta["sha256"], target_body_sha256=digest(target), dependency=old["dependency"],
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
    require(totals == (4, 1104, 890, 920, 30, 920, 46, 4, 1104), "scope")
    matrix = ("\n".join(trials)+"\n").encode()
    require(digest(matrix) == "43e57d1ecbef6fd317c7e4ba38a26c9b12aa75247e7c49ab00a48ecd14240806", "all trials")
    print("negative controls", checked, "compiler bytes", fields, "redirects")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  descendants=descendants, manifests=manifests)
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2, sort_keys=True)+"\n").encode(),
            "trials.tsv": matrix}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    parser.add_argument("--prior", type=Path, default=PACKET.parent)
    parser.add_argument("--output-dir", type=Path)
    args = parser.parse_args()
    for name, data in analyze(args).items():
        if args.output_dir:
            (args.output_dir / name).write_bytes(data)
        else:
            require((PACKET / name).read_bytes() == data, "replay drift "+name)
        print(digest(data), name)

