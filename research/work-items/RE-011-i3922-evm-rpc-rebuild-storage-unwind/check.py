#!/usr/bin/env python3
"""Static LSDA/CFI comparison of the previously authored Rust storage probe."""
import argparse
import copy
import hashlib
import importlib.util
import io
import json
import sys
from pathlib import Path
import capstone
import elftools
from elftools.elf.elffile import ELFFile
from elftools.dwarf.callframe import CallFrameInfo

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = HERE.parent / "RE-011-i3922-evm-rpc-rebuild-storage-key"
if not __debug__:
    raise RuntimeError("Assertions required; do not run with -O")
spec = importlib.util.spec_from_file_location("prior", PRIOR / "check.py")
prior = importlib.util.module_from_spec(spec)
spec.loader.exec_module(prior)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def va(elf, addr, size):
    sections = [s for s in elf.iter_sections() if s["sh_flags"] & 2
                and s["sh_type"] != "SHT_NOBITS"
                and s["sh_addr"] <= addr and addr+size <= s["sh_addr"]+s["sh_size"]]
    assert len(sections) == 1
    s = sections[0]
    return s.data()[addr-s["sh_addr"]:addr-s["sh_addr"]+size]

def uleb(raw, pos):
    value = shift = 0
    while True:
        assert pos < len(raw) and shift < 64
        b = raw[pos]
        pos += 1
        value |= (b & 127) << shift
        if b < 128:
            return value, pos
        shift += 7

def lsda(raw, extent):
    # The actual selected records omit LPStart and type tables; no actions.
    assert raw[:3] == bytes.fromhex("ffff01")
    size, pos = uleb(raw, 3)
    end = pos + size
    assert end <= len(raw)
    rows = []
    while pos < end:
        row = []
        for _ in range(4):
            v, pos = uleb(raw, pos)
            row.append(v)
        start, length, pad, action = row
        assert length > 0 and start+length <= extent and pad < extent and action == 0
        assert not rows or rows[-1][0]+rows[-1][1] <= start
        rows.append(row)
    assert pos == end
    return rows, raw[:end]

def disposition(rows, offset):
    match = [r for r in rows if r[0] <= offset < r[0]+r[1]]
    assert len(match) <= 1
    return ("absent", None) if not match else ("entry", match[0][2])

def frame(elf, target):
    dwarf = elf.get_dwarf_info()
    s = dwarf.eh_frame_sec
    parser = CallFrameInfo(s.stream, s.size, s.address, dwarf.structs, for_eh_frame=True)
    if target:
        f = parser._parse_entry_at(0x125b038 - s.address)
        assert f["initial_location"] == prior.START and f["address_range"] == 411
    else:
        symbols = [s for s in elf.get_section_by_name(".symtab").iter_symbols()
                   if "encode_storage_key" in s.name and s["st_info"]["type"] == "STT_FUNC"]
        assert len(symbols) == 1
        sym = symbols[0]
        f = next(x for x in parser.get_entries() if "initial_location" in x.header
                 and x["initial_location"] == sym["st_value"])
        assert f["address_range"] == sym["st_size"] == 415
    start = f["initial_location"]
    rows, raw = lsda(va(elf, f.lsda_pointer, 40), f["address_range"])
    cfi = []
    for r in f.get_decoded().table:
        cfa = r["cfa"]
        assert cfa.expr is None
        regs = {str(k): [v.type, v.arg] for k, v in r.items() if isinstance(k, int)}
        cfi.append(dict(offset=r["pc"]-start, cfa=[cfa.reg, cfa.offset], registers=regs))
    return dict(start=start, extent=f["address_range"], lsda_va=f.lsda_pointer,
                lsda_hex=raw.hex(), sites=rows, cfi=cfi,
                fde_hex=va(elf, s.address+f.offset, f["length"]+4).hex(),
                cie_hex=va(elf, s.address+f.cie.offset, f.cie["length"]+4).hex())

def state(rows, offset):
    found = [r for r in rows if r["offset"] <= offset]
    assert found
    return {k:v for k,v in found[-1].items() if k != "offset"}

def check_cfi(t, s, instructions):
    for i in instructions:
        assert state(t, prior.source_to_target(i.address)) == state(s, i.address), i.address

def check_handlers(t, s, instructions):
    mismatches = []
    calls = []
    for i in instructions:
        if i.mnemonic != "call":
            continue
        off = prior.source_to_target(i.address)
        a, b = disposition(t, off), disposition(s, i.address)
        assert a == disposition(t, off+i.size-1)
        assert b == disposition(s, i.address+i.size-1)
        mapped = (b[0], prior.source_to_target(b[1]) if b[1] else b[1])
        # Absence is intentionally not equated to explicit no-landing-pad.
        if a != mapped:
            mismatches.append(off)
        calls.append(dict(target_va=hex(prior.START+off), source_offset=i.address,
                          target=list(a), source=list(b), mapped_source=list(mapped)))
    assert mismatches == [274, 290], mismatches
    # Require both protected exception edges, not just counts.
    assert [(c["target_va"],c["target"][1]) for c in calls if c["target"][1]] == [
        ("0x3d47e20",346), ("0x3d47e64",367)]
    return calls

def main():
    args = argparse.ArgumentParser()
    args.add_argument("--write", action="store_true")
    args.add_argument("--rebuild", action="store_true")
    opts = args.parse_args()
    if opts.rebuild:
        prior.run([sys.executable, PRIOR/"check.py"])  # two builds, body/RELA/CFG and Rust controls
    target = (ROOT/"artifacts/node/115/hl-node").read_bytes()
    assert sha(target) == prior.DIGEST
    t = frame(ELFFile(io.BytesIO(target)), True)
    assert t["lsda_va"] == 0x304df8
    source = (PRIOR/"source-body.bin").read_bytes()
    instructions = list(prior.CS.disasm(source, 0))
    assert len(instructions) == 106
    frames = []
    for suffix in ["a", "b"]:
        folder = ROOT / ("work/worker44/replay-"+suffix)
        objects = [prior.extract(p) for p in folder.glob("*.rcgu.o")]
        objects = [x for x in objects if x]
        assert len(objects) == 1 and objects[0][0] == source
        prior.compare(va(ELFFile(io.BytesIO(target)), prior.START, 411),
                      source, objects[0][1])
        elf = ELFFile(io.BytesIO((folder/"probe").read_bytes()))
        f = frame(elf, False)
        # Linked body must agree outside the actual compiler relocations.
        linked = bytearray(va(elf, f["start"], 415))
        raw = bytearray(source)
        for r in objects[0][1]:
            linked[r["offset"]:r["offset"]+4] = bytes(4)
            raw[r["offset"]:r["offset"]+4] = bytes(4)
        assert linked == raw
        check_cfi(t["cfi"], f["cfi"], instructions)
        check_handlers(t["sites"], f["sites"], instructions)
        frames.append(f)
    assert frames[0] == frames[1]
    s = frames[0]
    calls = check_handlers(t["sites"], s["sites"], instructions)
    controls = []
    for kind in ["landing pad", "call-site start", "action", "truncation", "CFA", "saved register"]:
        tc, sc = copy.deepcopy(t), copy.deepcopy(s)
        try:
            if kind == "landing pad":
                sc["sites"][1][2] += 1
            elif kind == "call-site start":
                sc["sites"][1][0] += 23
            elif kind == "action":
                bad = bytearray.fromhex(s["lsda_hex"])
                bad[-1] = 1
                lsda(bad,415)
                raise RuntimeError("accepted action")
            elif kind == "truncation":
                lsda(bytes.fromhex(s["lsda_hex"])[:-1],415)
                raise RuntimeError("accepted truncation")
            elif kind == "CFA":
                sc["cfi"][7]["cfa"][1] += 8
            else:
                sc["cfi"][7]["registers"]["3"][1] += 8
            check_cfi(tc["cfi"], sc["cfi"], instructions)
            check_handlers(tc["sites"], sc["sites"], instructions)
        except (AssertionError, KeyError):
            controls.append(kind)
        else:
            raise AssertionError("accepted "+kind)
    out = dict(target_sha256=prior.DIGEST, parent_commit="d8c5c8a31ed4ad535eeaea101e73c2d3cf2f1046",
               capstone=capstone.__version__, pyelftools=elftools.__version__,
               compiler=prior.run(["rustc","+1.95.0","-vV"]).strip(),
               target=t, source=s, calls=calls, cfi_instruction_states_equal=106,
               protected_call_edges_equal=2, call_dispositions_equal=12,
               call_disposition_mismatches=2, controls_rejected=controls,
               inputs={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in [
                   PRIOR/"candidate.rs",PRIOR/"check.py",PRIOR/"source-body.bin",prior.SHIM]})
    path = HERE/"comparison.json"
    if opts.write:
        path.write_text(json.dumps(out,indent=2)+"\n", encoding="utf-8")
    else:
        assert json.loads(path.read_text(encoding="utf-8")) == out
    print("PASS: 106 mapped CFI states; 2 protected cleanup edges; 12/14 call dispositions equal; 2 retained absent/zero-pad mismatches; 6 controls rejected")

if __name__ == "__main__":
    main()
