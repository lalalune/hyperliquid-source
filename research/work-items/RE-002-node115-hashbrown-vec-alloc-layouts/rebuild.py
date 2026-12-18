"""Compare complete compiler outputs to node #115 with separate raw and relocation-qualified results."""
import argparse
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
              "41c6b3bb0ec561d5d4c9395350420bf18436a03c4da2e3fe5e96cbeee33c64c2", (585, 598)),
    "census": ("01766d1b81aa41e9eef0f90ca444834740834f6f6b18c74a5d14c208c6b86ae3",
               "a0f9ec4bf74ba8482d995cf1cd2d9c840e880ed7c52bfc872291e463311321cf",
               (954, 969, 979, 988, 995, 1065, 1251, 1268, 1272, 1453, 1474)),
}
PROBE = "c3755a2caf8ffac6e779c66d7fa9ca05f87bfba86ac3e8905c8f6a07449a9e14"
VEC = "drop_in_place$LT$alloc..vec..Vec$LT$"
DEQUE = "drop_in_place$LT$alloc..collections..vec_deque..VecDeque$LT$"
DROP = "alloc..vec..Vec$LT$T$C$A$GT$$u20$as$u20$core..ops..drop..Drop$GT$4drop"


def family(symbol):
    return next((k for k in (VEC, DEQUE, DROP) if k in symbol), None)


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
            if not family(s.name):
                continue
            sec = obj.get_section(ix)
            code = sec.data()
            require(sec["sh_flags"] & 4 and not s["st_value"] and s["st_size"] == len(code), "whole body")
            fields = []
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
            yield code, dict(object=name, symbol=s.name, bytes=len(code), sha256=digest(code),
                             relocations=fields)


def build(args):
    for file, pin in INPUTS.items():
        path = args.prior / PRIOR / "harness/thinlto_sv1" / file
        require(digest(path.read_bytes()) == pin, "Wave 20 inputs")
    rustc = subprocess.check_output(["rustc", "+1.95.0", "-V"], text=True)
    require(rustc.strip() == "rustc 1.95.0 (59807616e 2026-04-14)", "rustc version")
    manifests, programs = {}, {}
    require(digest((PACKET / "probe.rs").read_bytes()) == PROBE, "probe")
    for n in (2, 4):
        for config in ("plain", "shared", "arc", "deque"):
            key = f"{n}-{config}"
            files = objects(args.target.resolve(), PACKET, n, config)
            manifests[key] = {name: digest(code) for name, code in files.items()}
            programs[key] = list(extract(files))
    require(len(programs) == 8, "all profiles")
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
            require(a not in rows and r["target"] == "node115" and r["dependency"] == "rust-alloc" and
                    r["end"] == a+n and not r["relocation_qualified"] and
                    digest(code) == r["source_body_sha256"] and family(r["source_symbol"]), "previous candidate")
            rows[a] = (packet, index, r, code)
    require(len(rows) == 13, "archived scope")
    return rows


def analyze(args):
    manifests, programs = build(args)
    previous = priors(args.prior)
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    require(digest(image) == TARGET, "target")
    elf = ELFFile(BytesIO(image))
    frames = {f["start"]: f for f in fde_extents(image)[1] if f["section"] == ".text"}
    rel = {a: b for a, k, b in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data()) if k == 8}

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

    def inspect(addr, meta):
        refs = []
        for field in meta["relocations"]:
            off = field["offset"]
            dst = disp(addr, off)
            require(field["kind"] == 9 and field["symbol"] == "_rjem_sdallocx", "deallocation")
            refs.append(dict(offset=off, destination=dst, role="deallocate", got=allocator(dst)))
        require(len(refs) == {84: 1, 120: 2, 128: 2, 129: 2, 308: 3}[meta["bytes"]], "all references")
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
        profile = {308: "2-deque", 129: "2-plain"}.get(len(target), "2-arc")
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
        refs = inspect(addr, meta)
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
                   source_body_sha256=meta["sha256"], target_body_sha256=digest(target), dependency="rust-alloc",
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
    require(totals == (13, 1682, 1517, 1586, 69, 1586, 24, 8, 1065), "scope")
    matrix = ("\n".join(trials)+"\n").encode()
    require(digest(matrix) == "9f84d06684011caefcb701df4c1738ef2142cda689df631a560d5ef628abede6", "all trials")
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

