#!/usr/bin/env python3
"""Compile Rust and inspect captured ELF statically. Never execute captured code."""
import argparse
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import struct
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PRIOR = ROOT / "research/work-items/RE-008-i3928-staking-rebuild-epoch-search-closure/replay.py"
spec = importlib.util.spec_from_file_location("search_closure", PRIOR)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
sha = lambda b: hashlib.sha256(b).hexdigest()
START, SIZE = 0x37c5530, 553
FLAGS = [x.replace("-Ccodegen-units=16", "-Ccodegen-units=2") for x in m.base.FLAGS]
PLAN = [(526, 2, 0x646ebd8), (532, 9, 0x64df830), (541, 2, 0x646aa60), (547, 9, 0x64df830)]

def rejected(action):
    try:
        action()
    except (AssertionError, ValueError):
        return True
    return False

def symbol_data(objects, name):
    hits = [(o, sec, value, size) for o in objects for sym, kind, sec, value, size in o.symbols if sym == name and sec]
    assert len(hits) == 1, (name, len(hits))
    o, sec, value, size = hits[0]
    data = o.body(o.heads[sec])[value:value+size]
    relocs = [(at-value, info & 0xffffffff, addend, o.symbols[info >> 32][0])
        for h in o.heads if h[1] == 4 and h[7] == sec
        for at, info, addend in struct.iter_unpack("<QQq", o.body(h)) if value <= at < value+size]
    return data, relocs

def target_location(node, address):
    raw = node.read(address, 24)
    pointer = node.relative(address)
    size, line, col = struct.unpack_from("<QII", raw, 8)
    return dict(address=hex(address), raw_hex=raw.hex(), filename_pointer=hex(pointer),
                filename=node.read(pointer, size).decode(), line=line, column=col)

def check_location(data, filename, want):
    size, line, col = struct.unpack_from("<QII", data, 8)
    assert len(data) == 24 and data[:8] == bytes(8)
    assert (filename[:size].decode(), line, col) == (want["filename"], want["line"], want["column"])

def check_helper(code, relocations, target):
    assert len(code) == len(target) == SIZE
    assert len(relocations) == len(PLAN)
    mask = set()
    for (at, kind, addend, name), (offset, want_kind, destination) in zip(relocations, PLAN):
        assert (at, kind, addend) == (offset, want_kind, -4)
        if kind == 9:
            assert name.endswith("6option13unwrap_failed")
            assert code[at-2:at] == target[at-2:at] == b"\xff\x15"
        else:
            assert code[at-3:at] == target[at-3:at] == b"\x48\x8d\x3d"
        assert START + at + 4 + struct.unpack_from("<i", target, at)[0] == destination
        mask.update(range(at, at+4))
    assert all(code[i] == target[i] for i in range(SIZE) if i not in mask)
    return mask

def build(text, directory, flags):
    m.base.FLAGS = flags
    found = m.compile_library(text, directory)
    objects = [m.base.Object(b) for b in m.base.members((directory / "libp.rlib").read_bytes())]
    return found, objects

def compare(found, objects, node):
    name, (code, relocs) = m.find(found, "Iterator$GT$4next17")
    target = node.read(START, SIZE)
    mask = check_helper(code, relocs, target)
    assert node.fdes({START, 0x1680c10}) == {START: SIZE, 0x1680c10: 25}
    locations = []
    for at, kind, addend, symbol in relocs:
        if kind != 2: continue
        address = next(p[2] for p in PLAN if p[0] == at)
        want = target_location(node, address)
        data, pointers = symbol_data(objects, symbol)
        assert len(pointers) == 1 and pointers[0][:3] == (0, 1, 0)
        filename, no_relocs = symbol_data(objects, pointers[0][3])
        assert not no_relocs
        check_location(data, filename, want)
        locations.append(dict(target=want, compiled_hex=data.hex(), compiled_filename_hex=filename.hex(),
                              object_relocation=list(pointers[0]), code_relocation=list((at, kind, addend, symbol))))
        for offset in [8, 16, 20]:
            changed = bytearray(data); changed[offset] ^= 1
            assert rejected(lambda: check_location(changed, filename, want))
        changed = bytearray(filename); changed[0] ^= 1
        assert rejected(lambda: check_location(data, changed, want))
    assert node.relative(0x64df830) == 0x1680c10
    unwrap = node.read(0x1680c10, 25)
    assert unwrap[:7] == bytes.fromhex("554889e54889fa")
    assert unwrap[7:10] == bytes.fromhex("488d3d") and unwrap[14:19] == bytes.fromhex("be2b000000")
    message_address = 0x1680c10+14+struct.unpack_from("<i", unwrap, 10)[0]
    message = node.read(message_address, 43)
    assert message == b"called `Option::unwrap()` on a `None` value"
    assert unwrap[19:21] == b"\xff\x15"
    downstream_slot = 0x1680c10+25+struct.unpack_from("<i", unwrap, 21)[0]
    downstream = node.relative(downstream_slot)
    assert downstream_slot == 0x64df730
    # Retain the actual compiler wrapper and its relocation; never erase this edge.
    wrapper_name, (wrapper, wrapper_relocs) = m.find(found, "tree_step17")
    assert wrapper == b"\xe9\x00\x00\x00\x00" and wrapper_relocs == [(1, 4, -4, name)]
    caller = found["is_active_validator"]
    assert any(r[3] == wrapper_name for r in caller[1])
    md = m.capstone.Cs(m.capstone.CS_ARCH_X86, m.capstone.CS_MODE_64)
    instructions = list(md.disasm(target, START))
    assert sum(i.size for i in instructions) == SIZE
    starts = {i.address for i in instructions}
    branches = []
    for i in instructions:
        if i.mnemonic.startswith("j"):
            dest = int(i.op_str, 16); assert dest in starts
            branches.append([hex(i.address), hex(dest)])
    for offset in range(SIZE):
        if offset in mask: continue
        changed = bytearray(code); changed[offset] ^= 1
        assert rejected(lambda: check_helper(changed, relocs, target))
    for offset, _, _ in PLAN:
        changed = bytearray(target); changed[offset] ^= 1
        assert rejected(lambda: check_helper(code, relocs, changed))
    for index in range(4):
        changed = copy.deepcopy(relocs)
        row = list(changed[index]); row[2] = 0; changed[index] = tuple(row)
        assert rejected(lambda: check_helper(code, changed, target))
    return dict(target_sha256=m.base.TARGET, helper=dict(start=hex(START), end=hex(START+SIZE), symbol=name,
        compiled_hex=code.hex(), compiled_sha256=sha(code), target_sha256=sha(target),
        raw_equal_bytes=sum(a==b for a,b in zip(code,target)), extent=SIZE, nonrelocation_equal_bytes=SIZE-len(mask),
        mask_offsets=sorted(mask), relocations=relocs, instructions=len(instructions), branches=branches),
        locations=locations, unwrap=dict(start="0x1680c10", end="0x1680c29", raw_hex=unwrap.hex(),
        message_address=hex(message_address), message=message.decode(), downstream_slot=hex(downstream_slot),
        downstream_target=hex(downstream), downstream_status="not source-built or closed in this packet"),
        caller=dict(target_start="0x36c8430", target_extent=838, compiled_extent=len(caller[0]),
        compiled_hex=caller[0].hex(), compiled_sha256=sha(caller[0]), relocations=caller[1],
        comparison="extent-mismatch; no aligned-byte credit"),
        wrapper=dict(symbol=wrapper_name, compiled_hex=wrapper.hex(), relocations=wrapper_relocs,
        status="extra compiled tail-jump; target caller directly calls iterator"),
        controls=dict(nonrelocation_byte_changes_rejected=537, redirected_target_operands_rejected=4,
                      relocation_addend_changes_rejected=4, location_field_changes_rejected=8))

def main():
    parser=argparse.ArgumentParser(); parser.add_argument("--out", required=True); args=parser.parse_args()
    out=(ROOT/args.out).resolve(); assert out.is_relative_to(ROOT/"work"); out.mkdir(parents=True, exist_ok=True)
    version=subprocess.check_output(["rustc", "--version"], text=True).strip()
    assert version.startswith("rustc 1.95.0 ")
    node=m.base.Node(); text=m.source()
    first, objects=build(text,out/"first",FLAGS)
    record=compare(first,objects,node)
    second, objects=build(text,out/"second",FLAGS)
    assert record==compare(second,objects,node)
    # Record the prior compiler partition failure and a semantic mutation.
    old, _=build(text,out/"old-cgu16",[x.replace("-Ccodegen-units=2","-Ccodegen-units=16") for x in FLAGS])
    _, (old_code, old_relocs)=m.find(old,"Iterator$GT$4next17")
    assert len(old_code)==521 and rejected(lambda: check_helper(old_code,old_relocs,node.read(START,SIZE)))
    mutant=text.replace("    rows.next()\n}","    rows.next_back()\n}")
    assert mutant!=text
    changed, _=build(mutant,out/"backwards-mutant",FLAGS)
    assert rejected(lambda: m.find(changed,"Iterator$GT$4next17"))
    m.run_tests(text+"\n"+(HERE/"checks.rs").read_text(encoding="utf-8"),out/"tests",True)
    m.run_tests(mutant+"\n"+(HERE/"checks.rs").read_text(encoding="utf-8"),out/"mutant-tests",False)
    record["controls"].update(prior_cgu16_extent=521, backwards_mutation="compiled callee check and Rust tests rejected")
    record["tools"]={"rustc":version,"capstone":m.capstone.__version__,"python":sys.version.split()[0]}
    record["flags"]=FLAGS
    record["source_sha256"]=sha(text.encode())
    inputs=[PRIOR,m.PARENT,m.BASE,m.HERE/"search.rs",m.HERE/"checks.rs",HERE/"checks.rs",HERE/"replay.py",ROOT/"tools/elf_index.py",ROOT/"tools/byte_progress.py"]
    record["inputs"]={str(p.relative_to(ROOT)):sha(p.read_bytes()) for p in inputs}
    (out/"comparison.json").write_text(json.dumps(record,indent=2)+"\n", encoding="utf-8")
    print("two builds agree; iterator 537/537 outside 16 actual relocation bytes; complete extent 553")
    print("two Location payloads and filename relocations agree; both GOT calls reach 0x1680c10")
    print("caller extent 822 != 838; extra 5-byte wrapper retained; no caller identity claim")
if __name__=="__main__": main()
