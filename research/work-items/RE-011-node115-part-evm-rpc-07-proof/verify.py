"""Offline comparison of frame recovery and exception routing for node #115."""
import io
import json
import sys
import tempfile
from pathlib import Path

import capstone
import elftools
from elftools.dwarf.callframe import CallFrameInfo
from elftools.elf.elffile import ELFFile

if not __debug__:
    raise RuntimeError("assertions required")
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent / "RE-011-i3922-evm-rpc-rebuild-storage-key"))
import check as prior
from fde_extents import uleb

BASE = 0x3d47d20


def read(elf, section, va, size):
    sec = elf.get_section_by_name(section)
    off = va - sec["sh_addr"]
    assert 0 <= off <= sec["sh_size"] - size
    return sec.data()[off:off + size]


def decode(raw, body):
    # Omitted LPStart and type table, ULEB128 call-site records.
    assert raw[:3] == b"\xff\xff\x01"
    size, pos = uleb(raw, 3, len(raw))
    end = pos + size
    assert end <= len(raw) and not any(raw[end:])
    starts = {i.address for i in prior.CS.disasm(body, 0)}
    rows = []
    while pos < end:
        lo, pos = uleb(raw, pos, end)
        length, pos = uleb(raw, pos, end)
        pad, pos = uleb(raw, pos, end)
        action, pos = uleb(raw, pos, end)
        hi = lo + length
        assert lo in starts and hi in starts | {len(body)}
        assert length and (not rows or lo >= rows[-1][1])
        assert pad in starts and action == 0
        rows.append((lo, hi, pad))
    return rows


def frame(entry, pc):
    row = next(r for r in reversed(entry) if r["pc"] <= pc)
    cfa = row["cfa"]
    assert cfa.expr is None
    return cfa.reg, cfa.offset, sorted((k, v.type, v.arg) for k, v in row.items()
                                       if isinstance(k, int))


def landing(rows, pc):
    # Keep uncovered intervals distinct from an explicit zero landing pad.
    return next((pad for lo, hi, pad in rows if lo <= pc < hi), None)


def verify_routes(calls, target, source):
    gaps = []
    for call in calls:
        s = call["source_offset"]
        t = int(call["target_va"], 16) - BASE
        a, b = landing(target, t), landing(source, s)
        if a is None:
            assert b == 0 and call["relocation"]["symbol"] == "_rjem_sdallocx"
            gaps.append(t + BASE)
            continue
        assert b is not None
        assert a == prior.source_to_target(b), "cleanup destination mismatch"
    assert gaps == [0x3d47e32, 0x3d47e42]
    assert [(int(c["target_va"], 16), landing(target, int(c["target_va"], 16) - BASE))
            for c in calls if landing(target, int(c["target_va"], 16) - BASE)] == [
                (0x3d47e20, 0x15a), (0x3d47e64, 0x16f)]


def verify(folder):
    data = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    digest = prior.sha(data)
    assert digest == "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
    print("node115", digest, "capstone", capstone.__version__, "pyelftools", elftools.__version__)
    print(prior.run(["rustc", "+1.95.0", "--version"]).strip())
    elf = ELFFile(io.BytesIO(data))
    dwarf = elf.get_dwarf_info()
    sec = dwarf.eh_frame_sec
    cfi = CallFrameInfo(sec.stream, sec.size, sec.address, dwarf.structs, True)
    target = cfi._parse_entry_at(0x125b038 - sec.address)
    assert (target.header.initial_location, target.header.address_range,
            target.lsda_pointer) == (BASE, 411, 0x304df8)
    caller = cfi._parse_entry_at(0x125b218 - sec.address)
    assert (caller.header.initial_location, caller.header.address_range) == (0x3d48700, 301)
    code = read(elf, ".text", 0x3d48700, 301)
    edge = next(i for i in prior.CS.disasm(code, 0x3d48700) if i.address == 0x3d48716)
    assert edge.mnemonic == "call" and edge.operands[0].imm == BASE
    print(hex(edge.address), edge.bytes.hex(), edge.mnemonic, edge.op_str)
    body = read(elf, ".text", BASE, 411)
    record = json.loads((prior.HERE / "comparison.json").read_text())
    assert prior.sha(prior.SHIM.read_bytes()) == record["reused_shim_sha256"]
    prior.HERE = HERE  # compile the adapter from this checkout via candidate.rs
    obj, rels, name = prior.build(folder)
    calls, jumps, count = prior.compare(body, obj, rels)
    assert (count, len(calls)) == (106, 14)
    for call, old in zip(calls, record["calls"], strict=True):
        assert all(v == old[k] for k, v in call.items()), call
    print("target", len(body), prior.sha(body), "object", len(obj), prior.sha(obj))
    print("mapped instructions", count, "branches", len(jumps), "call relocations", len(rels))
    linked = ELFFile(io.BytesIO((folder / "probe").read_bytes()))
    symbol, = linked.get_section_by_name(".symtab").get_symbol_by_name(name)
    start = symbol["st_value"]
    source, = (e for e in linked.get_dwarf_info().EH_CFI_entries()
               if getattr(e, "header", {}).get("initial_location") == start)
    assert source.header.address_range == symbol["st_size"] == len(obj)
    linked_body = read(linked, ".text", start, len(obj))
    # Check that linker relaxation changes only calls, preserving instruction offsets.
    for i in prior.CS.disasm(obj, 0):
        chunk = linked_body[i.address:i.address + i.size]
        if i.mnemonic == "call":
            ins, = prior.CS.disasm(chunk, i.address)
            assert ins.mnemonic == "call" and ins.size == i.size
        else:
            assert chunk == i.bytes
    tt, st = target.get_decoded().table, source.get_decoded().table
    for i in prior.CS.disasm(obj, 0):
        assert frame(st, start + i.address) == frame(tt, BASE + prior.source_to_target(i.address))
    print("CFI rows", len(tt), len(st), "equal recovery states", count, frame(tt, BASE + 0x15a))
    raw = read(elf, ".gcc_except_table", target.lsda_pointer, 28)
    compiled = read(linked, ".gcc_except_table", source.lsda_pointer, 32)
    tr, sr = decode(raw, body), decode(compiled, obj)
    print("target LSDA", raw.hex(), tr)
    print("source LSDA", compiled.hex(), sr)
    verify_routes(calls, tr, sr)
    print("12 matching call routes including 2 cleanup edges; target gap vs source zero at both normal frees")
    for i in prior.CS.disasm(body, BASE):
        if i.mnemonic == "call" or 0x3d47e7a <= i.address or i.address in (
                0x3d47d35, 0x3d47d4f, 0x3d47da3, 0x3d47e13, 0x3d47e28):
            pad = landing(tr, i.address - BASE)
            print(hex(i.address), i.bytes.hex(), i.mnemonic, i.op_str,
                  "=> " + hex(BASE + pad) if pad else "-")
    # Valid instruction boundary, wrong ownership state. Must fail semantic check.
    corrupt = raw.replace(b"\xda\x02", b"\xef\x02")
    changed = decode(corrupt, body)
    assert changed != tr
    try:
        verify_routes(calls, changed, sr)
    except AssertionError as err:
        assert str(err) == "cleanup destination mismatch"
        print("REJECT redirected concat cleanup", err)
    else:
        raise AssertionError("accepted wrong cleanup")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(dir=ROOT / "work") as temp:
        verify(Path(temp))
