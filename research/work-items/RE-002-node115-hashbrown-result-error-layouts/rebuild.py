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
              "9fd00a10d71ca2d9bfe4a0589d8fe7b19645be98e2ba803675f660a895699ae8",
              (5, 32, 146)),
    "wave2": ("b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
              "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2",
              (154, 158, 160, 164, 166, 167, 200)),
    "census": ("01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
               "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
               (914,)),
}
PROBES = {
    "mixed": ("985e4554b2f6ba3e2a302453e1409c8dc7dc1f2eb74749650f44b3f8fdd5e0c0",
              (2, 4, 8), ("json", "both", "typed", "rmp", "stream", "vec")),
    "tags": ("28ac0b73dfc7542cef173ec53fb095a6994bf99c1384c6c789757baad9b37bc2",
             (1, 2, 4), ("plain", "error")),
}
ERROR = "drop_in_place$LT$serde_json..error..ErrorCode$GT$"
CONTENT = "drop_in_place$LT$serde..__private..de..content..Content$GT$"
IO = "drop_in_place$LT$std..io..error..Error$GT$"
RESULT = "drop_in_place$LT$core..result..Result$LT$"


def kind_of(symbol):
    if RESULT not in symbol:
        return None
    if "rmp_serde..decode..Error" in symbol:
        return "rmp"
    if "serde_json..error..Error" in symbol:
        return "json"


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
        crates = [("serde_json", "1.0.120", "881ba70637ce60a1"),
                  ("serde", "1.0.217", "ec939fb3fa30a95f"),
                  ("bytes", "1.11.1", "d261ede992934e1d"),
                  ("tikv_jemallocator", "0.6.0", "25c9d07a6f09e7d1")]
        if path.name == "mixed":
            crates.append(("rmp_serde", "1.3.0", "7de8bb6ba8a5a0d0"))
        for name, version, suffix in crates:
            info = (deps / f"{name}-{suffix}.d").read_bytes()
            release = f"{name if name == 'serde_json' else name.replace('_', '-')}-{version}/src/lib.rs"
            require(release.encode() in info, release)
            cmd.extend(["--extern", f"{name}={deps}/lib{name}-{suffix}.rlib"])
        subprocess.run(cmd + ["probe.rs"], check=True, cwd=path)
        return {p.name: p.read_bytes() for p in sorted(Path(out).glob("*.rcgu.o"))}


def extract(files):
    units = {name: ELFFile(BytesIO(raw)) for name, raw in files.items()}
    symbols = {}
    for name, obj in units.items():
        for s in obj.get_section_by_name(".symtab").iter_symbols():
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
            selected = kind_of(s.name)
            if not selected and not any(item in s.name for item in (IO, ERROR, CONTENT)):
                continue
            sec = obj.get_section(ix)
            code = sec.data()
            require(sec["sh_flags"] & 4 and not s["st_value"] and s["st_size"] == len(code), "whole body")
            fields, switch, destinations = [], [], {}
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
                fields.append(dict(offset=k, width=4, kind=kind, addend=-4, symbol=label))
                if selected == "rmp" and kind == 2 and label.startswith(".rodata."):
                    require(target.data() == bytes(28) and not switch, "unplaced seven-way table")
                    for entry in rels[j].iter_relocations():
                        pos = entry["r_offset"]
                        dst = sym.get_symbol(entry["r_info_sym"])
                        require(pos == 4*len(switch) and entry["r_info_type"] == 2 and
                                dst["st_shndx"] == ix and not dst["st_value"], "table PC32 entry")
                        switch.append(entry["r_addend"] - pos)
                elif selected == "json" and kind == 2 and len(code) == 101 and label.startswith(".LCPI"):
                    raw = target.data()[ref["st_value"]:ref["st_value"]+16]
                    require(len(raw) == 16, "SIMD literal")
                    destinations[str(k)] = dict(sha256=digest(raw), value=int.from_bytes(raw, "little"))
                elif target and target["sh_flags"] & 4:
                    destinations[str(k)] = dict(sha256=digest(target.data()), bytes=target.data_size)
                elif kind == 4 and label != "_Unwind_Resume" and len(symbols.get(label, [])) == 1:
                    owner, item = symbols[label][0]
                    destinations[str(k)] = dict(sha256=digest(item.data()), bytes=item.data_size, object=owner)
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
                if config == "vec" and n != 4:
                    continue
                key = f"{family}-{n}-{config}"
                files = objects(args.target.resolve(), path, n, config)
                manifests[key] = {name: digest(code) for name, code in files.items()}
                programs[key] = list(extract(files))
    require(len(programs) == 22, "all profiles")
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
                    digest(code) == r["source_body_sha256"] and kind_of(r["source_symbol"]), "previous candidate")
            rows[a] = (packet, index, r, code)
    require(len(rows) == 11, "archived scope")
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

    def unwind(dst):
        thunk = read(dst, 6, ".plt")
        slot = dst+6+struct.unpack_from("<i", thunk, 2)[0]
        require(thunk[:2] == b"\xff\x25" and jumps[slot] == "_Unwind_Resume", "unwind import")
        return dict(plt=dst, slot=slot, symbol=jumps[slot])

    def helper(profile, addr, label, local):
        candidates = []
        units = [profile, "tags-1-plain"] if ERROR in label else [profile]
        for code, meta in (item for key in units for item in programs[key]):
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
                    elif name == "_Unwind_Resume" and field["kind"] == 4:
                        proofs.append(unwind(dest))
                    else:
                        require(CONTENT in label, "helper field")
                        proofs.append(dict(destination=dest, symbol=name,
                                           target_bytes=len(native(dest)) if dest in frames else None))
            candidates.append(dict(compiler=meta, comparison=result, references=proofs))
        winners = [c for c in candidates if c["references"]]
        if CONTENT in label:
            winners = [c for c in winners if c["compiler"]["sha256"] == local["sha256"]]
        require(len(winners) == 1, "independent matching helper")
        selected = winners[0]["compiler"]["sha256"]
        require(any(c["compiler"]["sha256"] == local["sha256"] for c in candidates), "local helper retained")
        require((local["sha256"] == selected) == (CONTENT in label), "local helper outcome")
        return dict(start=addr, bytes=len(native(addr)), target_body_sha256=digest(native(addr)), selected_sha256=selected, trials=candidates)

    helpers = {}
    calls = {
        0x14a9480: 0x14a88b0, 0x187da50: 0x189e140,
        0x22fb120: 0x2308f50, 0x2c93c10: 0x2c96c90,
    }
    payloads = {
        0x1d94fc0: (0x1dad070, 4179), 0x1d9b1a0: (0x1daead0, 172), 0x1d9dfa0: (0x1db6500, 1056),
        0x1da2940: (0x1db3b50, 216), 0x1da4a00: (0x2447f90, 938), 0x1da4e30: (0x1d96010, 243),
        0x1da7fa0: (0x1db0b40, 736),
    }

    def inspect(profile, addr, meta):
        refs = []
        kinds = Counter()
        for field in meta["relocations"]:
            off, name, kind = field["offset"], field["symbol"], field["kind"]
            dst = disp(addr, off)
            proof = dict(offset=off, destination=dst)
            if kind == 2 and addr == 0x1d9dfa0:
                source = meta["local_targets"][str(off)]
                raw = read(dst, 16, ".rodata")
                require(off == 13 and dst == 0x4507f0 and source["value"] == 5 and
                        source["sha256"] == digest(raw) and raw == (5).to_bytes(16, "little"), "enum literal")
                proof.update(role="literal", source=source)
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
            elif kind == 9:
                require(name == "_rjem_sdallocx", "deallocation")
                proof.update(role="deallocate", got=allocator(dst))
            elif kind == 4 and name == "_Unwind_Resume":
                proof.update(role="unwind", import_=unwind(dst))
            elif kind == 4 and any(tag in name for tag in (IO, ERROR, CONTENT)):
                if IO in name:
                    require(dst == calls[addr], "I/O helper")
                    role, witness = "io", profile
                elif ERROR in name:
                    require(addr in payloads and dst == 0x1daeb80, "ErrorCode helper")
                    role, witness = "error", "tags-4-plain"
                else:
                    require(addr == 0x2c93c10 and dst == 0x2c9d3f0, "Content helper")
                    role, witness = "content", profile
                key = f"{profile}@{dst:x}"
                local = meta["local_targets"][str(off)]
                if key not in helpers:
                    helpers[key] = helper(witness, dst, name, local)
                row = helpers[key]
                proof.update(role=role, binding=key, profile=witness, local=local,
                             local_extent_agrees=local["bytes"] == row["bytes"])
            else:
                require(kind == 4 and (dst, len(native(dst))) == payloads[addr], "payload edge")
                local = meta["local_targets"].get(str(off))
                require(local and local["bytes"] != len(native(dst)), "separate payload length")
                proof.update(role="payload", target_bytes=len(native(dst)), target_sha256=digest(native(dst)),
                             local=local)
            kinds[proof["role"]] += 1
            refs.append(proof)
        if addr in payloads:
            expected = Counter(error=1, payload=1, deallocate=2, unwind=1)
            if addr == 0x1d9dfa0:
                expected["literal"] = 1
        elif addr in (0x14a9480, 0x187da50):
            expected = Counter(switch=1, io=1, deallocate=2)
        else:
            expected = Counter(io=1, deallocate=3, unwind=1)
            if addr == 0x2c93c10:
                expected["content"] = 1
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
        profile = "tags-1-plain" if addr in payloads else (
            "mixed-4-vec" if kind_of(old["source_symbol"]) == "rmp" else "mixed-4-rmp")
        choices = []
        for key, functions in programs.items():
            scores, hits = [], []
            for code, meta in functions:
                if len(code) != len(target) or kind_of(meta["symbol"]) != kind_of(old["source_symbol"]):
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
        original_fields = [f.copy() for f in old["relocations"]]
        if addr == 0x1d9dfa0:
            require(original_fields[0]["offset"] == 12 and original_fields[0]["kind"] == 2, "prior PC32")
            require(before[8:12] == code[9:13] == target[9:13] and before[12:16] == code[13:17] == bytes(4),
                    "same SIMD opcode and ModRM, shifted field")
            original_fields[0]["offset"] = 13
        require([{k: f[k] for k in ("offset", "width", "kind", "addend")} for f in rels] == original_fields,
                "same field widths and count")
        if addr != 0x1d9dfa0:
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
    require(totals == (11, 1265, 983, 1070, 87, 1045, 55, 10, 1178), "scope")
    matrix = ("\n".join(trials)+"\n").encode()
    require(digest(matrix) == "f4d259743f3c15a1c4eb24b9525e07b70f759e57ea4398f0cf1439d66527c2b2", "all trials")
    print("negative controls", checked, "compiler bytes", 56, "switch bytes", fields, "redirects")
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

