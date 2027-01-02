"""Static account destruction comparison for Linux node #115."""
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
BASE = HERE.parent / "RE-001-node115-reth-genesis-drop"
sys.path[:0] = ["tools", str(HERE.parent / "RE-002-node115-dep-forks-reth-ethereum-forks-proof")]
import verify as prior
from byte_progress import compare, summarize
from fde_extents import fde_extents
from vaults_registry_i3925 import load, upsert_windows

sha = prior.sha
DATA, DOC = HERE / "accounts.bin", HERE / "records.json"
GUARD, VECTOR = 0x5bd16e0, 0x5bcf590
RESUME, PANIC = 0x63f0a50, 0x64df4c0
CASES = {
    GUARD: (0x5bd1792, 0x3fc860, 0x5bd3290, 0x5bd3393, "DropGuard", "rust-core",
            [0x5bd1b30, 0x5bd1b30, 0x5bd2ab0, 0x5bd2ab0, RESUME, PANIC]),
    VECTOR: (0x5bcf647, 0x3fc704, 0x5bcf080, 0x5bcf087, "alloc..vec..Vec$LT$T$C$A$GT$", "rust-alloc",
             [0x5bd2ab0, 0x5bd2ab0, PANIC, 0x5bcf010, RESUME, PANIC]),
}


def compile_objects(out, source=HERE / "act.rs", deps_needed=("bytes", "tikv_jemallocator")):
    subprocess.run(["cargo", "+1.95.0", "build", "--offline", "--locked", "--release", "-j4",
                    "--manifest-path", BASE / "Cargo.toml", "--target-dir", out], check=True)
    deps = out / "release/deps"
    cmd = ["rustc", "+1.95.0", "-O", "-Coverflow-checks=yes", "-Ccodegen-units=16",
           "--edition=2021", "--crate-type=rlib", "--out-dir", out, "-L", f"dependency={deps}"]
    for dep in deps_needed:
        lib, = deps.glob(f"lib{dep}-*.rlib")
        cmd += ["--extern", f"{dep}={lib}"]
    subprocess.run(cmd + [source], check=True)
    lib = out / f"lib{source.stem}.rlib"
    symbols = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = obj.get_section(sym["st_shndx"])
            if not (not sym["st_value"] and sym["st_size"] == sec.data_size):
                raise AssertionError()
            fields = []
            rels = obj.get_section_by_name(".rela" + sec.name)
            if rels:
                table = obj.get_section(rels["sh_link"])
                for r in rels.iter_relocations():
                    target = table.get_symbol(r["r_info_sym"])
                    name = target.name or obj.get_section(target["st_shndx"]).name
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       symbol=name, addend=r["r_addend"]))
            lsda = obj.get_section_by_name(".gcc_except_table." + sym.name)
            symbols[sym.name] = sec.data(), fields, lsda.data() if lsda else None
    return symbols


def check(start, raw, fields, table, native, lsda):
    if not (len(native) == len(raw)):
        raise AssertionError("extent")
    metrics = compare(raw, native, fields)
    if not (metrics["relocation_qualified"]):
        raise AssertionError("instruction")
    for r in fields:
        off = r["offset"]
        if not (start+off+4+struct.unpack_from("<i", native, off)[0] == r["destination"]):
            raise AssertionError("destination")
    if not (table == lsda):
        raise AssertionError("exception table")
    return metrics


def run(out):
    image = prior.NODE.read_bytes()
    if not (sha(image) == prior.SHA):
        raise AssertionError()
    elf = ELFFile(io.BytesIO(image))
    fdes = {f["start"]: f for f in fde_extents(image)[1]}

    def read(va, size):
        pos, = elf.address_offsets(va, size)
        return image[pos:pos+size]

    def body(va):
        return read(va, fdes[va]["end"] - va)

    def caller(func, site, dest):
        insn, = [i for i in prior.insns(body(func), func) if i.address == site]
        if not (insn.mnemonic == "call" and prior.target(insn) == dest):
            raise AssertionError()

    if not ((PANIC, 8, 0x1680cab) in struct.iter_unpack("<QQq", elf.get_section_by_name(".rela.dyn").data())):
        raise AssertionError()
    plt = elf.get_section_by_name(".rela.plt")
    names = elf.get_section(plt["sh_link"])
    slot = prior.target(prior.insns(read(RESUME, 6), RESUME)[0])
    if not ([names.get_symbol(r["r_info_sym"]).name for r in plt.iter_relocations()
            if r["r_offset"] == slot] == ["_Unwind_Resume"]):
        raise AssertionError()
    caller(0x5bcf8c0, 0x5bd033b, 0x5bcf080)
    symbols = compile_objects(out)
    blob, records = bytearray(), []
    for a, (end, ptr, parent, site, tag, dep, targets) in CASES.items():
        if not ((fdes[a]["end"], fdes[a]["lsda"], fdes[a]["section"]) == (end, ptr, ".text")):
            raise AssertionError()
        caller(parent, site, a)
        name, = [k for k in symbols if tag in k and len(symbols[k][0]) == end-a]
        raw, fields, table = symbols[name]
        if not (len(table) == 36):
            raise AssertionError()
        native, lsda = body(a), read(ptr, len(table))
        indirect = [i.address for i in prior.insns(native, a) if i.mnemonic == "call" and "rax + 0x20" in i.op_str]
        if not (indirect == [0x5bd174c if a == GUARD else 0x5bcf5d1]):
            raise AssertionError()
        helpers = {}
        for r, dest in zip(fields, targets, strict=True):
            r["destination"] = dest
            if not (r["kind"] == (9 if dest == PANIC else 4) and r["addend"] == -4):
                raise AssertionError()
            if not (raw[r["offset"]:r["offset"]+4] == bytes(4)):
                raise AssertionError()
            ref = r["symbol"]
            if dest in (RESUME, PANIC):
                if not (("panic_in_cleanup" if dest == PANIC else "_Unwind_Resume") in ref):
                    raise AssertionError()
            else:
                if not ({0x5bd1b30: "dying_next", 0x5bd2ab0: "BTreeMap", 0x5bcf010: "act..Account"}[dest] in ref):
                    raise AssertionError()
                other, mask, _ = symbols[ref]
                m = compare(other, body(dest), mask)
                if not (m["relocation_qualified"]):
                    raise AssertionError()
                proof = dict(symbol=ref, source_sha256=sha(other), comparison=m, fields=mask)
                if not (helpers.setdefault(hex(dest), proof) == proof):
                    raise AssertionError()
        metrics = check(a, raw, fields, table, native, lsda)
        print(hex(a), hex(end), dep, sha(raw), metrics, "LSDA", hex(ptr), len(table))
        for off, reason in [(0, "instruction"), (fields[0]["offset"], "destination"),
                            (None, "extent"), (None, "exception table")]:
            bad, bad_table = bytearray(native), bytearray(lsda)
            if off is not None:
                bad[off] ^= 1
            elif reason == "extent":
                bad.pop()
            else:
                bad_table[4] ^= 1
            try:
                check(a, raw, fields, table, bad, bad_table)
            except AssertionError as e:
                if not (str(e) == reason):
                    raise AssertionError()
                print("rejected", reason, off)
            else:
                raise AssertionError("accepted corruption")
        records.append(dict(start=a, end=end, dependency=dep, symbol=name, source_offset=len(blob),
                            source_body_sha256=sha(raw), target_body_sha256=sha(native), comparison=metrics,
                            relocations=fields, lsda_va=ptr, lsda=lsda.hex(), indirect=indirect, caller=parent,
                            call_site=site, uncredited_helpers=helpers))
        blob.extend(raw)
    summary = summarize([r["comparison"] for r in records])
    print(prior.SHA, summary)
    return bytes(blob), dict(target_sha256=prior.SHA, records=records, summary=summary)


def main():
    action, directory = sys.argv[1:]
    if not (action in ("--record", "--register", "--check")):
        raise AssertionError()
    blob, doc = run(Path(directory))
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(blob)
        DOC.write_bytes(artifact)
        return
    if not (DATA.read_bytes() == blob and DOC.read_bytes() == artifact):
        raise AssertionError()
    pins = {str(DATA): sha(blob), str(DOC): sha(artifact)}
    current = load()
    for i, r in enumerate(doc["records"]):
        a, end = r["start"], r["end"]
        label, shard = {
            GUARD: ("core::ptr::drop_in_place BTreeMap IntoIter DropGuard for genesis accounts", "rust-core-02"),
            VECTOR: ("alloc::vec::Vec::drop for hashed genesis account rows", "rust-alloc-02")
        }[a]
        w = dict(id=f"node115-genesis-account-{a:x}", label=f"{label} (layout probe, 0x{a:x})",
                 component="foundation", dependency=r["dependency"], target="node115", start=a, end=end,
                 target_body_sha256=r["target_body_sha256"], evidence=str(DOC),
                 source=dict(path=str(DATA), encoding="binary", offset=r["source_offset"], length=end-a,
                             body_sha256=r["source_body_sha256"]),
                 source_kind="Rust 1.95.0 account layout probe with bytes and jemalloc",
                 boundary_basis="Complete #115 FDE, equal-size symbol and matching LSDA",
                 relocations=dict(path=str(DOC), pointer=["records", i, "relocations"]))
        hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
        if action == "--register":
            if not (hits in ([], [w])):
                raise AssertionError(hits)
            upsert_windows([w], shard=f"research/byte-windows/dep-{shard}.json", evidence=pins)
        else:
            if not (hits == [w] and pins.items() <= current["evidence_sha256"].items()):
                raise AssertionError()


if __name__ == "__main__":
    main()
