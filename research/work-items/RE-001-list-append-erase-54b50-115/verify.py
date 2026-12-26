#!/usr/bin/env python3
"""Verify the RE-001 list append 0x5d54b50 / erase 0x5d54ba0 packet.

Checks, in order:
 1. Target binary digest matches provenance/artifacts.json.
 2. MANIFEST.sha256 entries match the packet files.
 3. main.txt and erase.txt regenerate byte-for-byte from fresh
    objdump runs.
 4. Every excerpt line's bytes match the raw binary at the file
    offset (virtual address minus 0x1000).
 5. Every FDE line in frames.txt is present in readelf output.
 6. Both censuses are reproduced: append exactly 6 direct calls and
    0 tail jumps; erase exactly 8 direct calls and 0 tail jumps,
    with exact site lists matching the committed TSVs.
 7. No stored qword / relocation for either routine address, and
    relocations.txt is empty.
 8. records.json holds semantic records only (no per-line detail
    list).
 9. Model spot checks (append order and return, erase frees and
    slot zeroing, null-slot no-op).
"""
import importlib.util
import json
import re
import struct
import subprocess
import sys
from hashlib import sha256
from pathlib import Path


EXPECTED_FRAMES_EXACT = ['003498c4 0000000000000024 003498c8 FDE cie=00000000 pc=0000000005d54b50..0000000005d54b9b', '003498ec 0000000000000034 003498f0 FDE cie=00000000 pc=0000000005d54ba0..0000000005d54c01', '0073426c 0000000000000038 00004040 FDE cie=00730230 pc=0000000005d6b530..0000000005d6b7d4', '00734b5c 0000000000000040 00004930 FDE cie=00730230 pc=0000000005d77770..0000000005d7833f', '007350bc 0000000000000058 00004e90 FDE cie=00730230 pc=0000000005d82240..0000000005d83d9a', '00739fa0 0000000000000038 00009d74 FDE cie=00730230 pc=0000000005defe00..0000000005df03d6', '0073a130 0000000000000054 00009f04 FDE cie=00730230 pc=0000000005df2380..0000000005df3659', '0073a2a4 0000000000000038 0000a078 FDE cie=00730230 pc=0000000005df6530..0000000005df6d1d', '0073e8bc 0000000000000040 0000e690 FDE cie=00730230 pc=0000000005e666a0..0000000005e68ceb']

def frames_exact_mismatch(value):
    return None if list(value) == EXPECTED_FRAMES_EXACT else 'frames.txt'

EXPECTED_RECORDS_EXACT = {'algorithm': {'append': ["Read the value from the holder's value source: the sub-object at holder + 0x68, then its + 0xd8 field.", 'Allocate a 0x18-byte node with operator new.', 'Store the value at node + 0x10 (node layout: next + 0x00, prev + 0x08, value + 0x10).', "Hook the node immediately before the holder's list sentinel at holder + 0x1260 (the sentinel's next is + 0x1260, prev is + 0x1268).", 'Increment the list size at holder + 0x1270 by 1.', "Return the sentinel's prev slot after the hook, which is the new node."], 'erase': ['Read the handle cell pointer from the slot at rsi: cell = *slot.', 'If the cell pointer is null, return at once: the size is unchanged and nothing is freed.', "Otherwise read the node from the cell's sole field: node = *cell.", 'Decrement the list size at holder + 0x1270 by 1.', 'Unhook the node from its list, then free it with the sized delete passing (node, 0x18).', 'Store 0 into the slot, then free the cell with the sized delete passing (cell, 8).', 'Return with no value.']}, 'census': {'append': {'direct_calls': 6, 'relative_relocations': 0, 'stored_qwords': 0, 'tail_jumps': 0}, 'erase': {'direct_calls': 8, 'relative_relocations': 0, 'stored_qwords': 0, 'tail_jumps': 0}, 'method': 'executable-LOAD-segment exhaustive E8/E9 scan with objdump confirmation, reproduced by census.py and re-run inside verify.py'}, 'consumers': {'append_sites': [{'caller_fde': '0x5d6b530..0x5d6b7d4', 'kind': 'call', 'note': "handle-cell lifecycle site: the caller allocates an 8-byte cell, stores the append return into it, frees the slot's previous cell with the sized delete passing (old cell, 8), and stores the new cell into the slot", 'site': '0x5d6b634'}, {'caller_fde': '0x5d77770..0x5d7833f', 'kind': 'call', 'site': '0x5d77b21'}, {'caller_fde': '0x5defe00..0x5df03d6', 'kind': 'call', 'site': '0x5defe9d'}, {'caller_fde': '0x5df2380..0x5df3659', 'kind': 'call', 'site': '0x5df2dcd'}, {'caller_fde': '0x5df6530..0x5df6d1d', 'kind': 'call', 'site': '0x5df65d3'}, {'caller_fde': '0x5e666a0..0x5e68ceb', 'kind': 'call', 'site': '0x5e66974'}], 'erase_sites': [{'caller_fde': '0x5d77770..0x5d7833f', 'kind': 'call', 'note': 'passes a stack slot address (lea) as rsi', 'site': '0x5d77c26'}, {'caller_fde': '0x5d82240..0x5d83d9a', 'kind': 'call', 'site': '0x5d82c1a'}, {'caller_fde': '0x5d82240..0x5d83d9a', 'kind': 'call', 'site': '0x5d82d0f'}, {'caller_fde': '0x5d82240..0x5d83d9a', 'kind': 'call', 'site': '0x5d83648'}, {'caller_fde': '0x5defe00..0x5df03d6', 'kind': 'call', 'site': '0x5defefb'}, {'caller_fde': '0x5df2380..0x5df3659', 'kind': 'call', 'site': '0x5df324a'}, {'caller_fde': '0x5df6530..0x5df6d1d', 'kind': 'call', 'site': '0x5df6636'}, {'caller_fde': '0x5e666a0..0x5e68ceb', 'kind': 'call', 'site': '0x5e67ae4'}], 'shared_callers': 'Five caller functions call both routines (0x5d77770, 0x5defe00, 0x5df2380, 0x5df6530, 0x5e666a0); the append-only caller is 0x5d6b530 and the erase-only caller is 0x5d82240. Caller bodies beyond the call sites are not pinned.'}, 'handle_protocol': {'cell': 'one 8-byte heap cell whose sole field holds the list node pointer', 'erase_slot': 'the slot whose address is passed in rsi; it holds null or a cell pointer, and erase zeroes it', 'lifecycle': "append returns the new node; a caller stores that node into a fresh 8-byte cell and the cell into a slot (observed at 0x5d6b634, including freeing the slot's previous cell with the sized delete passing (old cell, 8)); erase later takes the slot address, unhooks and frees the node, zeroes the slot, and frees the cell"}, 'layouts': {'holder_list': {'sentinel_next': '+0x1260', 'sentinel_prev': '+0x1268', 'size': '+0x1270'}, 'list_node': {'next': '+0x00', 'prev': '+0x08', 'size_bytes': '0x18', 'value': '+0x10'}, 'value_source': {'field': '+0xd8 of the sub-object at holder + 0x68'}}, 'observations': ["The append return equals the new node: after the hook the sentinel's prev slot holds the new node, and the 0x5d6b634 caller stores exactly that return value into its handle cell, which erase later unhooks — the hook-before-sentinel reading is cross-checked by this lifecycle, not assumed from the stub name alone.", "The erase null check is on the cell pointer (the slot's content), not on the node: a null slot is a no-op with the size untouched. A non-null cell is assumed to hold a live node of the holder's list; the routine checks neither the node's membership nor its liveness.", 'The hook and unhook operations themselves are PLT stubs (names _List_node_base::_M_hook and _M_unhook); only their call shapes and the observable link effects above are pinned, not their bodies.', 'The leading endbr64 in each routine is a genuine control-flow-integrity landing instruction present in the target binary, not a placeholder.', 'Append never reads or writes any holder field other than + 0x68 (read), + 0x1260/+ 0x1268 (via the hook) and + 0x1270 (increment); erase never reads or writes any holder field other than + 0x1270 (decrement).'], 'routines': [{'address': '0x5d54b50', 'arguments': {'rdi': 'holder pointer'}, 'fde': '0x5d54b50..0x5d54b9b', 'name': 'list append', 'returns': "the new list node (the sentinel's prev slot after the hook)", 'size_bytes': 75}, {'address': '0x5d54ba0', 'arguments': {'rdi': 'holder pointer', 'rsi': 'address of a handle slot (null or a cell pointer)'}, 'fde': '0x5d54ba0..0x5d54c01', 'name': 'list erase by handle', 'returns': 'nothing (void)', 'size_bytes': 97}], 'target': {'artifact': 'artifacts/node/115/hl-node', 'node': 115, 'provenance': 'provenance/artifacts.json', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'unknowns': ['The type and identity of the 8-byte value at [[holder + 0x68] + 0xd8]; only its load chain is pinned.', 'What the caller functions do with the list beyond appending and erasing through these routines.', 'The bodies of the _M_hook and _M_unhook PLT stubs beyond their observed link effects.']}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

def _exact_packet_check():
    _packet = __import__('pathlib').Path(__file__).resolve().parent
    if frames_exact_mismatch((_packet / 'frames.txt').read_text().splitlines()):
        raise SystemExit('frames.txt exact mismatch')
    if records_exact_mismatch(__import__('json').loads((_packet / 'records.json').read_text())):
        raise SystemExit('records.json exact mismatch')
_exact_packet_check()

HERE = Path(__file__).parent
ROOT = HERE.parents[2]
BIN = ROOT / "work/hl-node-115.bin"
MAIN_START, MAIN_END = 0x5D54B50, 0x5D54B9B
ERASE_START, ERASE_END = 0x5D54BA0, 0x5D54C01


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


def fresh_excerpt(start, end):
    text = subprocess.run(
        ["objdump", "-d", f"--start-address={hex(start)}",
         f"--stop-address={hex(end)}", str(BIN)],
        capture_output=True, text=True, check=True).stdout
    return text.replace(str(BIN), BIN.name)


# 1. Target digest.
artifacts = json.loads((ROOT / "provenance/artifacts.json").read_text())
want = next(f["sha256"] for f in artifacts["files"]
            if f["path"] == "artifacts/node/115/hl-node")
if sha256(BIN.read_bytes()).hexdigest() != want:
    fail("binary digest mismatch")

# 2. Manifest.
for line in (HERE / "MANIFEST.sha256").read_text().splitlines():
    digest, name = line.split("  ", 1)
    if sha256((HERE / name).read_bytes()).hexdigest() != digest:
        fail(f"manifest mismatch for {name}")

# 3. Excerpt regeneration (header normalized to the bare binary name,
# matching export_excerpts.py, so the check is not machine-specific).
if fresh_excerpt(MAIN_START, MAIN_END) != (HERE / "main.txt").read_text():
    fail("main.txt does not regenerate byte-for-byte")
if fresh_excerpt(ERASE_START, ERASE_END) != (HERE / "erase.txt").read_text():
    fail("erase.txt does not regenerate byte-for-byte")

# 4. Line bytes vs raw binary.
data = BIN.read_bytes()
for name, minimum in (("main.txt", 20), ("erase.txt", 32)):
    checked = 0
    for line in (HERE / name).read_text().splitlines():
        m = re.match(r"\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t|$)", line)
        if not m:
            continue
        va = int(m.group(1), 16)
        raw = bytes(int(b, 16) for b in m.group(2).split())
        if data[va - 0x1000:va - 0x1000 + len(raw)] != raw:
            fail(f"byte mismatch at {hex(va)} in {name}")
        checked += 1
    if checked < minimum:
        fail(f"too few lines checked in {name}: {checked}")
    print(f"lines checked in {name}: {checked}")

# 5. FDE ranges.
frames = subprocess.run(
    ["readelf", "--debug-dump=frames-interp", str(BIN)],
    capture_output=True, text=True, check=True).stdout
for line in (HERE / "frames.txt").read_text().splitlines():
    if line not in frames:
        fail(f"FDE not found: {line}")

# 6. Census reproduction.
census = subprocess.run(
    [sys.executable, str(HERE / "census.py"), "--sites"],
    capture_output=True, text=True, check=True).stdout
counts = json.loads(census)
app = counts["append"]
if (app["direct_calls"], app["tail_jumps"]) != (6, 0):
    fail(f"append census counts changed: {app}")
era = counts["erase"]
if (era["direct_calls"], era["tail_jumps"]) != (8, 0):
    fail(f"erase census counts changed: {era}")
for tsv, key in (("callers.tsv", "append"),
                 ("erase_callers.tsv", "erase")):
    sites = set()
    for line in (HERE / tsv).read_text().splitlines()[1:]:
        site, kind, _, _ = line.split("\t")
        sites.add((int(site, 16), kind))
    fresh_sites = {(int(va, 16), kind)
                   for va, kind in counts[key]["sites"]}
    if sites != fresh_sites:
        fail(f"{tsv} site list changed")

# 7. No stored qword / relocation for either routine address.
for addr in (MAIN_START, ERASE_START):
    if struct.pack("<Q", addr) in data:
        fail(f"stored qword found for {hex(addr)}")
relocs = subprocess.run(
    ["readelf", "--relocs", str(BIN)],
    capture_output=True, text=True, check=True).stdout
for needle in ("5d54b50", "5d54ba0"):
    if needle in relocs:
        fail(f"relocation found for {needle}")
if (HERE / "relocations.txt").read_text() != "":
    fail("relocations.txt is not empty")

# 8. Semantic records only.
records = json.loads((HERE / "records.json").read_text())
blob = json.dumps(records)
if "mnemonic" in blob or "instructions" in blob:
    fail("records.json carries line-level detail")
for key in ("target", "routines", "census", "consumers", "algorithm"):
    if key not in records:
        fail(f"records.json missing key {key}")

# 9. Model spot checks.
spec = importlib.util.spec_from_file_location(
    "append_erase_model", ROOT / "tools/list_append_erase_54b50_115.py")
model = importlib.util.module_from_spec(spec)
spec.loader.exec_module(model)
holder = model.Holder("first")
n1 = model.append(holder)
holder.source_value = "second"
n2 = model.append(holder)
assert holder.values() == ["first", "second"]
assert holder.sentinel.prev is n2
slot = model.Slot()
model.install_handle(slot, n2)
assert model.erase(holder, slot) == [("node", 0x18), ("cell", 8)]
assert holder.values() == ["first"] and holder.size == 1
assert slot.cell is None and n2.freed
empty = model.Slot()
assert model.erase(holder, empty) == []
assert holder.size == 1
holder.check_links()

print("ALL CHECKS PASSED")
