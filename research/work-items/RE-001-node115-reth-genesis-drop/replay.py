"""Offline #115 reth Genesis cleanup and direct-callee comparisons."""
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
sys.path[:0] = ["tools", str(HERE.parent / "RE-002-node115-dep-forks-reth-ethereum-forks-proof")]
import verify as prior
from byte_progress import compare
from fde_extents import fde_extents
from vaults_registry_i3925 import load, upsert_windows

sha = prior.sha
START = 0x5bce4d0
END = 0x5bce62c
DATA = HERE / "genesis.bin"
DOC = HERE / "comparison.json"


def build(directory):
    subprocess.run(["cargo", "+1.95.0", "build", "--locked", "--offline", "--release",
                    "-j", "4", "--manifest-path", HERE / "Cargo.toml", "--target-dir", directory],
                   check=True)
    lib = Path(directory) / "release/libgenesis.rlib"
    symbols = {}
    for member in subprocess.check_output(["ar", "t", lib], text=True).splitlines():
        if not member.endswith(".o"):
            continue
        obj = ELFFile(io.BytesIO(subprocess.check_output(["ar", "p", lib, member])))
        for sym in obj.get_section_by_name(".symtab").iter_symbols():
            if sym["st_info"]["type"] != "STT_FUNC" or not sym["st_size"]:
                continue
            sec = obj.get_section(sym["st_shndx"])
            assert not sym["st_value"] and sym["st_size"] == sec.data_size
            fields = []
            rels = obj.get_section_by_name(".rela" + sec.name)
            if rels:
                table = obj.get_section(rels["sh_link"])
                for r in rels.iter_relocations():
                    target = table.get_symbol(r["r_info_sym"])
                    name = target.name or obj.get_section(target["st_shndx"]).name
                    fields.append(dict(offset=r["r_offset"], width=4, kind=r["r_info_type"],
                                       symbol=name, addend=r["r_addend"]))
            symbols[sym.name] = sec.data(), fields
    return symbols


def qualify(raw, native, fields):
    assert len(raw) == len(native), "extent"
    m = compare(raw, native, fields)
    assert m["relocation_qualified"], "literal"
    for r in fields:
        off = r["offset"]
        assert START+off+4+struct.unpack_from("<i", native, off)[0] == r["destination"], "binding"
    return m


def probe(directory):
    image = prior.NODE.read_bytes()
    assert sha(image) == prior.SHA
    fdes = {r["start"]: r["end"] for r in fde_extents(image)[1]}
    elf = ELFFile(io.BytesIO(image))

    def body(a):
        length = fdes[a] - a
        pos, = elf.address_offsets(a, length)
        return image[pos:pos+length]

    assert fdes[START] == END
    caller = {i.address: i for i in prior.insns(body(0x5bce630), 0x5bce630)}
    assert caller[0x5bce652].mnemonic == "call" and prior.target(caller[0x5bce652]) == START
    symbols = build(directory)
    key, = [s for s in symbols if "drop_in_place$LT$genesis..Genesis$GT$" in s]
    raw, fields = symbols[key]
    native = body(START)
    insns = prior.insns(native, START)
    indirect = [i.address for i in insns if i.mnemonic == "call" and "rax + 0x20" in i.op_str]
    assert indirect == [0x5bce5be, 0x5bce60c]
    controls = {}
    # Resolve from the actual object symbols at each call, including both
    # references to the same iteration helper and both account cleanup paths.
    expected = [0x5bd2e10, 0x5bd2290, 0x64df4a0, 0x5bd2290, 0x5bd3290,
                0x5bd33b0, 0x64df4c0, 0x5bd3290, 0x63f0a50, 0x64df4c0]
    imports = {0x64df4a0: "_rjem_sdallocx", 0x64df4c0: "panic_in_cleanup", 0x63f0a50: "_Unwind_Resume"}
    for r, dest in zip(fields, expected, strict=True):
        name = r["symbol"]
        r["destination"] = dest
        assert r["kind"] == (9 if dest in (0x64df4a0, 0x64df4c0) else 4)
        assert r["addend"] == -4 and raw[r["offset"]:r["offset"]+4] == bytes(4)
        if dest in imports:
            assert imports[dest] in name
            continue
        assert ("dying_next" if dest == 0x5bd2290 else "BTreeMap") in name
        helper, rels = symbols[name]
        m = compare(helper, body(dest), rels)
        assert m["relocation_qualified"]
        record = dict(symbol=name, body_sha256=sha(helper), target_body_sha256=sha(body(dest)), comparison=m)
        assert controls.setdefault(hex(dest), record) == record
    metrics = qualify(raw, native, fields)
    print(prior.SHA, hex(START), hex(END), sha(raw), flush=True)
    print(metrics, flush=True)
    for dest, control in controls.items():
        print("helper only", dest, control["comparison"]["bytes"], "bytes", flush=True)
    for off, reason in [(0xe1, "literal"), (0x16, "binding"), (None, "extent")]:
        bad = bytearray(native)
        if off is None:
            bad.pop()
        else:
            bad[off] ^= 1
        try:
            qualify(raw, bad, fields)
        except AssertionError as e:
            assert str(e) == reason
            print("rejected", off, reason, flush=True)
        else:
            raise AssertionError("accepted mutation")
    doc = dict(target_sha256=prior.SHA, start=START, end=END, symbol=key, target_body_sha256=sha(native),
               source_body_sha256=sha(raw), comparison=metrics, relocations=fields,
               indirect_calls=indirect, uncredited_helpers=controls)
    return raw, doc


def main():
    action, directory = sys.argv[1:]
    assert action in ("--record", "--check", "--register")
    raw, doc = probe(directory)
    artifact = (json.dumps(doc, indent=2)+"\n").encode()
    if action == "--record":
        DATA.write_bytes(raw)
        DOC.write_bytes(artifact)
        return
    assert DATA.read_bytes() == raw and DOC.read_bytes() == artifact
    pins = {str(DATA): sha(raw), str(DOC): sha(artifact)}
    w = dict(id="node115-reth-genesis-drop-5bce4d0", label="core::ptr::drop_in_place of reth Genesis layout (0x5bce4d0)",
             component="foundation", dependency="rust-core", target="node115", start=START, end=END,
             target_body_sha256=doc["target_body_sha256"], evidence=str(DOC),
             source=dict(path=str(DATA), encoding="binary", offset=0, length=len(raw), body_sha256=sha(raw)),
             source_kind="Rust 1.95.0 layout probe with vendored bytes and serde_json",
             boundary_basis="Complete #115 FDE and equal-size drop_in_place symbol",
             relocations=dict(path=str(DOC), pointer=["relocations"]))
    current = load()
    hits = [v for v in current["windows"] if v["target"] == "node115" and v["start"] < END and START < v["end"]]
    if action == "--register":
        assert hits in ([], [w])
        upsert_windows([w], shard="research/byte-windows/dep-rust-core-02.json", evidence=pins)
    else:
        assert hits == [w] and pins.items() <= current["evidence_sha256"].items()


if __name__ == "__main__":
    main()
