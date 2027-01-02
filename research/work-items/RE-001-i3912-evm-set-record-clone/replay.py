"""Static node 115 comparison of the evm set record clone at 0x3ec4290 (issue 3912)."""
import io
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

import capstone
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent.relative_to(Path.cwd())
sys.path.insert(0, "research/work-items/RE-001-node115-genesis-account-cleanup")
from rebuild import check, prior, sha, fde_extents, load, upsert_windows

BIN, DOC = HERE / "objects.bin", HERE / "records.json"
TARGET, SIZE = 0x3ec4290, 319
SITES = [0x387995c, 0x38be4b4, 0x38be84c]
CALLEES = {0x1680e80: "_RNvNtCsgEmfK2I1SDS_4core9panicking9panic_fmt", 0x6355830: "_rjem_malloc",
           0x63577f0: "_rjem_mallocx", 0x141e251: "_RNvNtCslNYArtu3iFV_5alloc5alloc18handle_alloc_error"}
LABELS = {0x141e251: "alloc::alloc::handle_alloc_error"}
MD = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
MD.detail = True


class Image:
    def __init__(self, data):
        self.data = data
        self.elf = ELFFile(io.BytesIO(data))
        self.rel = {}
        for sec in self.elf.iter_sections():
            if sec["sh_type"] == "SHT_RELA" and sec.name in (".rela.dyn", ".rela.plt"):
                names = self.elf.get_section(sec["sh_link"])
                for r in sec.iter_relocations():
                    name = names.get_symbol(r["r_info_sym"]).name if r["r_info_sym"] else None
                    self.rel[r["r_offset"]] = (r["r_info_type"], r["r_addend"], name)
        tab = self.elf.get_section_by_name(".symtab")
        self.names = {s["st_value"]: s.name for s in tab.iter_symbols() if s["st_value"]} if tab else {}

    def read(self, a, n):
        pos, = self.elf.address_offsets(a, n)
        return self.data[pos:pos+n]

    def fields(self, a, n):
        """Every RIP-relative field and every rel32 call: offset, field address, instruction text."""
        out = []
        for i in MD.disasm(self.read(a, n), a):
            if i.disp_offset and (i.modrm & 0xc7) == 5:
                out.append((i.address - a + i.disp_offset, i.address + i.size + i.disp, i.mnemonic, i.op_str))
            elif i.mnemonic == "call" and i.bytes[0] == 0xe8:
                out.append((i.address - a + 1, int(i.op_str, 16), i.mnemonic, i.op_str))
        return out

    def slot_name(self, slot, reg):
        kind, addend, name = self.rel[slot]
        if kind == 6:
            return kind, name
        if not (kind == 8):
            raise AssertionError()
        if self.names:
            return kind, self.names[addend]
        w = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] == addend]
        if not (addend in CALLEES and len(w) == 1 and LABELS.get(addend, CALLEES[addend]) in w[0]["label"]):
            raise AssertionError(hex(addend))
        return kind, CALLEES[addend]

    def location(self, a):
        raw = self.read(a, 24)
        kind, addend, _ = self.rel[a]
        if not (kind == 8):
            raise AssertionError()
        n, line, col = struct.unpack_from("<QII", raw, 8)
        return self.read(addend, n), line, col


def build(out):
    env = dict(os.environ, CARGO_INCREMENTAL="0")
    subprocess.run(["cargo", "+1.95.0", "build", "--release", "--offline", "--locked",
                    "--target", "x86_64-unknown-linux-gnu", "--target-dir", str(out),
                    "--manifest-path", str(HERE / "harness/Cargo.toml")], check=True, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return Path(out) / "x86_64-unknown-linux-gnu/release/i3912_set_record_bin"


def run(out):
    node = Image(prior.NODE.read_bytes())
    if not (sha(node.data) == prior.SHA == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"):
        raise AssertionError()
    print("Linux AMD64 node #115", prior.SHA)
    fdes = {f["start"]: f for f in fde_extents(node.data)[1]}
    fde = fdes[TARGET]
    if not (fde["end"] == TARGET+SIZE and fde["section"] == ".text" and not fde["lsda"]):
        raise AssertionError()
    for site in SITES:
        insn = node.read(site, 5)
        if not (insn[0] == 0xe8 and site + 5 + struct.unpack_from("<i", insn, 1)[0] == TARGET):
            raise AssertionError()
    print("direct call sites", " ".join(hex(s) for s in SITES))
    reg = load()
    exe = build(out)
    mine = Image(exe.read_bytes())
    sym, = [s for s in mine.elf.get_section_by_name(".symtab").iter_symbols() if "clone_record" in s.name]
    a = sym["st_value"]
    if not (sym["st_size"] == SIZE):
        raise AssertionError()
    raw = mine.read(a, SIZE)
    tf, mf = node.fields(TARGET, SIZE), mine.fields(a, SIZE)
    if not ([f[0] for f in tf] == [f[0] for f in mf]):
        raise AssertionError()
    fields = []
    for (off, field, mn, ops), (_, mfield, mmn, mops) in zip(tf, mf):
        if not (mn == mmn):
            raise AssertionError()
        if mn == "lea" and ops.startswith("rdi"):
            what = node.read(field, 28)
            if not (what == mine.read(mfield, 28) == b"Hash table capacity overflow"):
                raise AssertionError()
            kind, desc = 2, "string " + what.decode()
        elif mn == "lea" and ops.startswith("rdx"):
            loc = node.location(field)
            if not (loc == mine.location(mfield)):
                raise AssertionError()
            kind, desc = 2, "Location %s:%d:%d" % (loc[0].decode(), loc[1], loc[2])
        elif mn == "lea":
            if not (node.read(field, 16) == mine.read(mfield, 16) == b"\xff" * 16):
                raise AssertionError()
            kind, desc = 2, "16-byte EMPTY control group"
        else:
            nk, name = node.slot_name(field, reg)
            mk, mname = mine.slot_name(mfield, reg)
            if not ((nk, name) == (mk, mname)):
                raise AssertionError((hex(off), name, mname))
            kind, desc = 9, name
        fields.append(dict(offset=off, width=4, kind=kind, addend=-4, symbol=desc, destination=field))
        raw = raw[:off] + bytes(4) + raw[off+4:]
    print("probe", sym.name, SIZE, "bytes")
    for f in fields:
        print("  field", f["offset"], f["kind"], f["symbol"])
    native = node.read(TARGET, SIZE)
    metrics = check(TARGET, raw, fields, b"", native, b"")
    for pos in range(SIZE+1):
        bad = bytearray(native)
        if pos == SIZE:
            bad.pop()
        else:
            bad[pos] ^= 1
        try:
            check(TARGET, raw, fields, b"", bad, b"")
        except AssertionError as e:
            if not (str(e) in ("extent", "instruction", "destination")):
                raise AssertionError()
        else:
            raise AssertionError("accepted mutation")
    print(hex(TARGET), hex(TARGET+SIZE), sha(raw), metrics, "rejected", SIZE+1)
    row = dict(start=TARGET, end=TARGET+SIZE, fde=fde["fde"], source_offset=0, symbol=sym.name,
               target_body_sha256=sha(native), source_body_sha256=sha(raw), comparison=metrics, relocations=fields)
    srcs = ["harness/Cargo.toml", "harness/Cargo.lock", "harness/l/Cargo.toml", "harness/l/src/lib.rs",
            "harness/b/Cargo.toml", "harness/b/src/main.rs"]
    return raw, dict(target_sha256=prior.SHA, records=[row],
                     source_sha256={p: sha((HERE / p).read_bytes()) for p in srcs})


def main():
    mode, out = sys.argv[1:]
    if not (mode in ("--record", "--register", "--check")):
        raise AssertionError()
    raw, doc = run(Path(out))
    record = (json.dumps(doc, indent=2)+"\n").encode()
    if mode == "--record":
        BIN.write_bytes(raw)
        DOC.write_bytes(record)
        return
    if not (BIN.read_bytes() == raw and DOC.read_bytes() == record):
        raise AssertionError()
    pins = {str(DOC): sha(record), str(BIN): sha(raw)}
    reg = load()
    row = doc["records"][0]
    a, end = row["start"], row["end"]
    w = dict(id=f"node115-i3912-evm-set-record-clone-{a:x}", component="evm", target="node115",
             start=a, end=end, target_body_sha256=row["target_body_sha256"],
             label=f"Derived Clone of a record with a u64 and a HashSet of 20-byte Copy keys, std hashbrown 0.16.1 RawTable clone inlined; names and key type inferred ({a:#x})",
             evidence=str(DOC), source_kind="rustc 1.95.0 cargo ThinLTO probe with tikv-jemallocator 0.6.0",
             source=dict(path=str(BIN), encoding="binary", length=end-a, offset=0,
                         body_sha256=row["source_body_sha256"]),
             boundary_basis="Complete node 115 FDE, three direct calls from evm functions, equal-size linked probe symbol",
             relocations=dict(path=str(DOC), pointer=["records", 0, "relocations"]))
    hits = [v for v in reg["windows"] if v["target"] == "node115" and v["start"] < end and a < v["end"]]
    if not (hits == [w] or (mode == "--register" and not hits)):
        raise AssertionError()
    if mode == "--register":
        upsert_windows([w], shard="research/byte-windows/fp-evm.json", evidence=pins)
    else:
        if not (pins.items() <= reg["evidence_sha256"].items()):
            raise AssertionError()


if __name__ == "__main__":
    main()
