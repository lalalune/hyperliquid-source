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
    "wave2": ("b7016cd659bbbb8b289cef467e3db9b6a5942a1a4f49049626ec9adb711eb0f0",
              "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2", (75, 297)),
    "census": ("01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
               "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
               (967, 968, 1034, 1295, 1296)),
}
PROBE = "9d62b23821b4e91bde6ee10eb22668cd487cf3d548f0b53b1dd97a5434b11944"


def family(symbol):
    if "VecDeque" in symbol and "drop..Dropper" in symbol:
        return "Dropper"
    if "alloc..collections..vec_deque..VecDeque" in symbol and "Drop$GT$4drop" in symbol:
        return "VecDeque"
    if "drop_in_place$LT$core..iter..adapters..map..Map$LT$alloc..vec..into_iter" in symbol:
        return "Map"
    if "alloc..vec..Vec" in symbol and "Clone$GT$5clone17" in symbol:
        return "Vec clone"
    if "alloc4sync16Arc" in symbol and "9drop_slow17" in symbol:
        return "Arc"
    if "23LinkedList" in symbol and "push_back" in symbol:
        return "push_back"
    if "alloc..collections..linked_list..LinkedList" in symbol and "Drop$GT$4drop" in symbol:
        return "LinkedList"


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
        name = "tikv_jemallocator-25c9d07a6f09e7d1"
        require(b"tikv-jemallocator-0.6.0/src/lib.rs" in (deps / f"{name}.d").read_bytes(), name)
        cmd.extend(["--extern", f"tikv_jemallocator={deps}/lib{name}.rlib"])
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
                if target and target["sh_flags"] & 4:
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
    for n in (2, 4, 8):
        for config in ("plain", "extra", "arc"):
            key = f"{n}-{config}"
            files = objects(args.target.resolve(), PACKET, n, config)
            manifests[key] = {name: digest(code) for name, code in files.items()}
            programs[key] = list(extract(files))
    require(len(programs) == 9, "all profiles")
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
                    r["dependency"] == ("rust-core" if a == 0x28286e0 else "rust-alloc") and
                    r["end"] == a+n and not r["relocation_qualified"] and
                    digest(code) == r["source_body_sha256"] and family(r["source_symbol"]), "previous candidate")
            rows[a] = (packet, index, r, code)
    require(len(rows) == 7, "archived scope")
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

    payloads = {0x16bc1a0: (0x16bab30, 201), 0x24f9930: (0x24716c0, 730),
                0x28286e0: (0x24716c0, 730), 0x24b0e90: (0x24716c0, 730)}
    slots = {
        "_rjem_malloc": ("allocate", 0x64df480, 0x6355830),
        "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error": ("alloc_error", 0x64df490, 0x141e251),
        "_RNvNtCslNYArtu3iFV_5alloc7raw_vec12handle_error": ("vec_error", 0x64df498, 0x141e264),
    }
    dynamic = {r["r_offset"]: elf.get_section_by_name(".dynsym").get_symbol(r["r_info_sym"]).name
               for r in elf.get_section_by_name(".rela.dyn").iter_relocations() if r["r_info_type"] == 6}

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
                require(dst == slot and rel[dst] == target, "allocation slot")
                proof.update(role=role, addend=target, target=digest(native(target)))
            elif kind == 9 and name == "memcpy":
                require(dst == 0x64df508 and dynamic[dst] == name, "memcpy import")
                proof.update(role="copy", symbol=name)
            elif kind == 4 and family(name) == "Dropper":
                require(addr == 0x24f9930 and dst == 0x24b0e90, "deque guard")
                (code, child), = [(code, c) for code, c in programs[profile]
                                  if c["symbol"] == name.removeprefix(".text.")]
                result = compare(code, native(dst), child["relocations"])
                require(len(code) == len(native(dst)) == 116 and result["relocation_qualified"], "deque helper")
                proof.update(role="guard", target_sha256=digest(native(dst)), compiler=child,
                             comparison=result, references=inspect(profile, dst, child))
            elif kind == 4 and name == "_Unwind_Resume":
                thunk = read(dst, 6, ".plt")
                slot = dst+6+struct.unpack_from("<i", thunk, 2)[0]
                require(thunk[:2] == b"\xff\x25" and jumps[slot] == name, "unwind import")
                proof.update(role="unwind", slot=slot)
            else:
                require(kind == 4 and ("drop_in_place" in name or "Drop$GT$4drop" in name), "drop edge")
                require((dst, len(native(dst))) == payloads[addr], "payload FDE")
                local = meta["local_targets"].get(str(off))
                require(local and local["bytes"] != len(native(dst)), "separate payload length failure")
                proof.update(role="payload", target_bytes=len(native(dst)), target_sha256=digest(native(dst)),
                             local=local)
            kinds[proof["role"]] += 1
            refs.append(proof)
        expected = {
            "VecDeque": Counter(payload=4, cleanup=3, guard=1, unwind=1),
            "Dropper": Counter(payload=2, cleanup=1, unwind=1),
            "Map": Counter(payload=2, deallocate=2, cleanup=1, unwind=1),
            "Arc": Counter(payload=1, deallocate=2, unwind=1),
            "Vec clone": Counter(allocate=1, copy=1, vec_error=1),
            "push_back": Counter(allocate=1, alloc_error=1, deallocate=1, unwind=1),
            "LinkedList": Counter(deallocate=1),
        }[family(meta["symbol"])]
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
        profile = "4-plain" if addr == 0x2e4bb60 else "4-arc"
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
    require(totals == (7, 1230, 1084, 1110, 26, 1110, 30, 7, 1230), "scope")
    matrix = ("\n".join(trials)+"\n").encode()
    require(digest(matrix) == "2fe4b8b423cadef2995d74ae58917359c898ea9e3ba6f928c237eb477c9f5aa3", "all trials")
    print("negative controls", checked, "compiler bytes", fields, "redirects")
    report = dict(target_sha256=TARGET, bodies_sha256=digest(bodies), records=records,
                  manifests=manifests)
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

