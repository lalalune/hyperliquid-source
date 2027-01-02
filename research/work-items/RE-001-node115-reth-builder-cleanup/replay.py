"""Rebuild and verify the #115 chain builder and its unwind cleanup, offline."""
import csv
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

if not __debug__:
    raise SystemExit("assertions required")
HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
PRIOR = HERE.parent / "RE-002-node115-dep-forks-reth-ethereum-forks-proof"
sys.path[:0] = [str(PRIOR), "tools"]
import verify as prior
from byte_progress import compare, summarize
from vaults_registry_i3925 import load, upsert_windows

sha = prior.sha
STARTS = prior.START + [0x5bce630, 0x5bce700]
# The final two helpers corroborate the reconstruction only.
ROLES = {**{f"pair{i}": a for i, a in enumerate(prior.START)},
         "hl_fork_drop..Builder$GT$": 0x5bce630, "hl_fork_drop..Forks$GT$": 0x5bce700,
         "alloc..vec..Vec$LT$T$C$A$GT$$u20$as": 0x5bcf6e0,
         "btree..map..BTreeMap$LT$K$C$V$C$A$GT$$u20$as": 0x5bd2f30}
FILES = [HERE / "objects.bin", HERE / "records.json"]


def destination(name, i):
    for key, a in ROLES.items():
        if key in name:
            return 4, a
    if "7dispose17h" in name:
        return 4, 0x5bce4d0
    if name.startswith(".LCPI"):
        return 2, 0x452990
    if name == "_rjem_sdallocx":
        return 9, 0x64df4a0
    return prior.binding(name, i)


def compile_objects(directory):
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
                    "-j", "4", "--manifest-path", HERE / "Cargo.toml", "--target-dir", directory],
                   check=True)
    lib = directory / "release/libhl_fork_drop.rlib"
    result = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for s in obj.get_section_by_name(".symtab").iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC" or not s["st_size"]:
                continue
            for key, a in ROLES.items():
                if key not in s.name:
                    continue
                sec = obj.get_section(s["st_shndx"])
                if not (a not in result and s["st_value"] == 0 and s["st_size"] == sec.data_size):
                    raise AssertionError()
                rels = obj.get_section_by_name(".rela" + sec.name)
                syms = obj.get_section(rels["sh_link"])
                fields = []
                for r in rels.iter_relocations():
                    sym = syms.get_symbol(r["r_info_sym"])
                    name = sym.name or obj.get_section(sym["st_shndx"]).name
                    if name.startswith(".LCPI"):
                        pos = sym["st_value"]
                        if not (obj.get_section(sym["st_shndx"]).data()[pos:pos+16] == (2).to_bytes(16, "little")):
                            raise AssertionError()
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       symbol=name, addend=r["r_addend"]))
                result[a] = (s.name, sec.data(), fields)
    if not (set(result) == set(ROLES.values())):
        raise AssertionError()
    return result


def qualify(a, raw, native, fields):
    if not (len(raw) == len(native)):
        raise AssertionError("boundary")
    metrics = compare(raw, native, fields)
    if not (metrics["relocation_qualified"]):
        raise AssertionError("literal")
    insns = prior.insns(native, a)
    ends = {i.address+i.size: i for i in insns}
    for r in fields:
        k, dest = destination(r["symbol"], STARTS.index(a))
        off = r["offset"]
        if not (r["kind"] == k and r["addend"] == -4 and raw[off:off+4] == bytes(4)):
            raise AssertionError()
        i = ends[a+off+4]
        if not ((i.imm_offset if k == 4 else i.disp_offset) == i.size-4):
            raise AssertionError()
        if not (prior.target(i) == dest):
            raise AssertionError("destination")
        r["destination"] = hex(dest)
    return metrics


def run(directory):
    if not (sha(prior.NODE.read_bytes()) == prior.SHA):
        raise AssertionError()
    objects = compile_objects(directory)
    ledger = HERE.parent / "RE-001-node115-fde-residual-ledger-s3/residual.tsv"
    with ledger.open() as f:
        bounds = {int(a, 16): int(b, 16) for a, b, _, _, _, owner in
                  list(csv.reader(f, delimiter="\t"))[1:] if not owner}
    records, blob, controls = [], bytearray(), []
    with prior.NODE.open("rb") as f:
        elf = ELFFile(f)
        body, names = prior.check_node(elf)
        if not (len(body(0x5bce4d0)) == 348):
            raise AssertionError()
        pos, = elf.address_offsets(0x452990, 16)
        f.seek(pos)
        if not (f.read(16) == (2).to_bytes(16, "little")):
            raise AssertionError()
        if not ((0x64df4a0, 8, 0x635de30) in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())):
            raise AssertionError()
        keys = [0, 2, 1, *range(3, 16)]
        for j, a in enumerate(STARTS):
            symbol, raw, fields = objects[a]
            native = body(a)
            if not (bounds[a] == a+len(native)):
                raise AssertionError()
            metrics = qualify(a, raw, native, fields)
            if j < 8:
                label = "reth-chainspec builder inserts " + " and ".join(names[k] for k in keys[2*j:2*j+2])
                if not (sum(r["destination"] == "0x5bce630" for r in fields) == 2):
                    raise AssertionError()
            else:
                label = "core::ptr::drop_in_place of reth " + ("builder" if j == 8 else "fork collections")
            records.append(dict(start=a, end=bounds[a], label=label, symbol=symbol, source_offset=len(blob),
                                source_body_sha256=sha(raw), target_body_sha256=sha(native),
                                relocations=fields, comparison=metrics))
            blob.extend(raw)
            print(hex(a), label, metrics["raw_equal_bytes"], "/", len(raw), "raw,", len(fields), "fields")
            if j == 7:
                if not (blob == bytes.fromhex((PRIOR / "compiler.hex").read_text())):
                    raise AssertionError()
            if j == 8:
                for off, why in [(0, "literal"), (fields[1]["offset"], "destination"), (None, "boundary")]:
                    bad = bytearray(native)
                    if off is None:
                        bad.pop()
                    else:
                        bad[off] ^= 1
                    try:
                        qualify(a, raw, bad, fields)
                    except AssertionError as e:
                        if not (str(e) == why):
                            raise AssertionError()
                        print("rejected", why, off)
                    else:
                        raise AssertionError("accepted corrupt builder")
        for a in [0x5bcf6e0, 0x5bd2f30]:
            symbol, raw, fields = objects[a]
            m = compare(raw, body(a), fields)
            if not (m["relocation_qualified"]):
                raise AssertionError()
            controls.append(dict(start=a, symbol=symbol, comparison=m, body_sha256=sha(raw)))
    summary = summarize([r["comparison"] for r in records])
    print(sha(blob), summary)
    doc = dict(target_sha256=prior.SHA, summary=summary, records=records, uncredited_controls=controls)
    return bytes(blob), (json.dumps(doc, indent=2)+"\n").encode()


def registry(register):
    data, evidence = FILES
    rows = json.loads(evidence.read_bytes())["records"]
    pins = {str(p): sha(p.read_bytes()) for p in FILES}
    windows = []
    for i, r in enumerate(rows):
        a = r["start"]
        windows.append(dict(id=f"node115-reth-builder-{a:x}", target="node115", start=a, end=r["end"],
                            label=r["label"]+f" (0x{a:x})", component="foundation",
                            dependency="vendored-crates" if i < 8 else "rust-core",
                            target_body_sha256=r["target_body_sha256"], evidence=str(evidence),
                            source=dict(path=str(data), encoding="binary", offset=r["source_offset"],
                                        length=r["end"]-a, body_sha256=r["source_body_sha256"]),
                            source_kind="Rust 1.95.0 reth builder layout probe with jemalloc",
                            boundary_basis="Complete #115 FDE and equal-size object symbol",
                            relocations=dict(path=str(evidence), pointer=["records", i, "relocations"])))
    current = load()
    for w in windows:
        hits = [v for v in current["windows"] if v["target"] == "node115" and
                v["start"] < w["end"] and w["start"] < v["end"]]
        if not (hits == [w] or (register and not hits)):
            raise AssertionError((w["id"], hits))
    if register:
        for group, shard in [(windows[:8], "vendored-crates-06"), (windows[8:], "rust-core-02")]:
            upsert_windows(group, shard=f"research/byte-windows/dep-{shard}.json", evidence=pins)
    else:
        if not (pins.items() <= current["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    option, directory = sys.argv[1:]
    if not (option in ("--record", "--register", "--check")):
        raise AssertionError()
    for path, content in zip(FILES, run(Path(directory)), strict=True):
        if option == "--record":
            path.write_bytes(content)
        if not (path.read_bytes() == content):
            raise AssertionError()
    if option != "--record":
        registry(option == "--register")
