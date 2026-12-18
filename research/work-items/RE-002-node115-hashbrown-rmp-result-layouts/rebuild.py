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
              (153, 154, 155, 156, 157, 159, 160, 161, 164, 165, 167, 168, 169, 171, 173, 179, 180)),
    "census": ("01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
               "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
               (871, 1355, 1361, 1362, 1365, 1367, 1368, 1369, 1370, 1372, 1373, 1374, 1376, 1377,
                1378, 1380, 1384, 1388, 1391, 1392, 1396, 1399, 1403, 1405, 1407, 1413)),
}
PROBES = {
    "choices": ("4029384855c7057a11470a2d8a1dccef395ab9a8ade852fa2dfbe89ad048687f",
                (2, 3, 4, 8), ("err", "vec", "boxed", "rmp", "all")),
    "vectors": ("ac2dd4b017ebce72cbabcfa19c70c9d94567d7c2abe6c479e7d84306ad6430b1",
                (2, 4), ("io", "vec", "rmp")),
}
IO = "drop_in_place$LT$std..io..error..Error$GT$"
RESULT = "drop_in_place$LT$core..result..Result$LT$"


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
        for name, version, suffix in [("rmp_serde", "1.3.0", "7de8bb6ba8a5a0d0"),
                                      ("tikv_jemallocator", "0.6.0", "25c9d07a6f09e7d1")]:
            info = (deps / f"{name}-{suffix}.d").read_bytes()
            release = f"{name.replace('_', '-')}-{version}/src/lib.rs"
            require(release.encode() in info, release)
            cmd.extend(["--extern", f"{name}={deps}/lib{name}-{suffix}.rlib"])
        subprocess.run(cmd + ["probe.rs"], check=True, cwd=path)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def extract(files):
    for name, raw in files.items():
        obj = ELFFile(BytesIO(raw))
        require(obj["e_type"] == "ET_REL" and obj["e_machine"] == "EM_X86_64", "Rust object")
        require(all(s["sh_type"] != "SHT_REL" for s in obj.iter_sections()), "explicit addends")
        sym = obj.get_section_by_name(".symtab")
        rels = {s["sh_info"]: s for s in obj.iter_sections() if s["sh_type"] == "SHT_RELA"}
        for s in sym.iter_symbols():
            ix = s["st_shndx"]
            if not isinstance(ix, int) or s["st_info"]["type"] != "STT_FUNC":
                continue
            is_result = RESULT in s.name and "rmp_serde..decode..Error" in s.name
            if not (is_result or IO in s.name):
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
                if kind == 2 and label.startswith(".rodata."):
                    require(target.data() == bytes(28) and not switch, "unplaced seven-way table")
                    for entry in rels[j].iter_relocations():
                        pos = entry["r_offset"]
                        dst = sym.get_symbol(entry["r_info_sym"])
                        require(pos == 4*len(switch) and entry["r_info_type"] == 2 and
                                dst["st_shndx"] == ix and not dst["st_value"], "table PC32 entry")
                        switch.append(entry["r_addend"] - pos)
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
    manifests, programs = {}, {}
    for family, (pin, units, variants) in PROBES.items():
        path = PACKET / family
        require(digest((path / "probe.rs").read_bytes()) == pin, family)
        for n in units:
            for config in variants:
                key = f"{family}-{n}-{config}"
                files = objects(args.target.resolve(), path, n, config)
                manifests[key] = {name: digest(code) for name, code in files.items()}
                programs[key] = list(extract(files))
    require(len(programs) == 26, "all profiles")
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
    require(len(rows) == 43, "archived scope")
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
            if kind == 2:
                require(name.startswith(".rodata.") and len(meta["switch"]) == 7, "switch field")
                words = read(dst, 28, ".rodata")
                expected = b"".join(struct.pack("<i", addr + x - dst) for x in meta["switch"])
                require(words == expected and all(0 <= x < meta["bytes"] for x in meta["switch"]), "switch arms")
                for j in range(len(words)):
                    changed = bytearray(words)
                    changed[j] ^= 1
                    require(changed != expected and digest(changed) != digest(words), "table corruption")
                proof.update(role="switch", sha256=digest(words), offsets=meta["switch"])
            elif kind == 9:
                require(name == "_rjem_sdallocx", "deallocation")
                proof.update(role="deallocate", got=allocator(dst))
            elif kind == 4 and IO in name:
                require(dst == (0x189e140 if addr == 0x1888240 else 0x3025e80), "I/O helper")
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
                require(kind == 4 and "drop_in_place$LT$result_probe..main..Choice" in name and
                        name.split("Choice")[1][:2] == meta["symbol"].split("Choice")[1][:2], "payload role")
                local = meta["local_targets"][str(off)]
                require(dst in frames and local["bytes"] != len(native(dst)), "separate payload length")
                proof.update(role="opaque_payload", bytes=len(native(dst)), sha256=digest(native(dst)), local=local)
            kinds[proof["role"]] += 1
            refs.append(proof)
        expected = Counter(switch=1, io=1, deallocate=1 if meta["bytes"] == 66 else 3 if meta["bytes"] == 117 else 2)
        if meta["bytes"] == 66:
            expected["opaque_payload"] = 1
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
        profile = ("choices-4-rmp" if len(target) == 66 else
                   "vectors-4-vec" if addr == 0x1888240 else "vectors-4-rmp")
        choices = []
        for key, functions in programs.items():
            scores, hits = [], []
            for code, meta in functions:
                if len(code) != len(target) or RESULT not in meta["symbol"]:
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
    require(totals == (43, 3574, 2811, 2922, 111, 2866, 177, 26, 2299), "scope")
    matrix = ("\n".join(trials)+"\n").encode()
    require(digest(matrix) == "f0277cfe255d6f791c26bc35485d3a91c208d7fc93efca520135a22a77e9b5a4", "all trials")
    print("negative controls", checked, "compiler bytes", 28*len(records), "switch bytes", fields, "redirects")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  helpers=helpers, manifests=manifests)
    return {"bodies.bin": bytes(bodies), "records.json": (json.dumps(report, indent=2)+"\n").encode(),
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

