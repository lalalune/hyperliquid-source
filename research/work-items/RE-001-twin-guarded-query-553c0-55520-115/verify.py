#!/usr/bin/env python3
"""Packet checker for RE-001-twin-guarded-query-553c0-55520-115.

Checks, all against the materialized node #115 binary:
  1. binary SHA-256 matches provenance/artifacts.json
  2. MANIFEST.sha256 matches every packet file
  3. excerpts + frames.txt regenerate byte-for-byte via export_excerpts.py
  4. every excerpt instruction line's bytes match the raw binary
     (file offset = virtual address - 0x1000 in the executable LOAD segment)
  5. every frames.txt FDE line is present in fresh readelf output
  6. census: executable-LOAD E8/E9 scan gives exactly the recorded sites;
     no stored qwords in data segments; no relocation mentions either address
  7. records.json is semantic-only (no per-instruction mnemonic list)
  8. model spot checks (import the tools/ model and exercise the behavior)

Run from the repository root: python3 <packet>/verify.py
Prints ALL CHECKS PASSED or exits non-zero naming the failed check.
"""
import hashlib
import importlib.util
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path.cwd()
PACKET = ROOT / "research/work-items/RE-001-twin-guarded-query-553c0-55520-115"
BIN = ROOT / "work/hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXEC = [(0x1418300, 0x1419300, 0x4FD88A0)]
DATA = [(0x63F0BA0, 0x63F2BA0, 0x0FBE80), (0x64ECA20, 0x64EFA20, 0x0103E8)]
EXCERPTS = {
    "twin_a.txt": (0x5D553C0, 0x5D554E4),
    "twin_b.txt": (0x5D55520, 0x5D55644),
    "cleanup_a.txt": (0x5D5538E, 0x5D553C0),
    "cleanup_b.txt": (0x5D554E4, 0x5D55516),
}
EXPECTED_SITES = {0x5D553C0: [(0x5EA300A, "call")],
                  0x5D55520: [(0x5EA877A, "call")]}
EXPECTED_FDES = ["0000000005d553c0..0000000005d554e4",
                 "0000000005d55520..0000000005d55644",
                 "0000000005d5538e..0000000005d553c0",
                 "0000000005d554e4..0000000005d55516",
                 "0000000005ea2e40..0000000005ea3c83",
                 "0000000005ea85b0..0000000005ea93f1"]


def fail(msg):
    print(f"FAIL: {msg}")
    sys.exit(1)


EXPECTED_RECORDS_EXACT = {'behavior': [{'action': 'Zero the output record at entry (int 0, tag 0, pointer null), unconditionally, before the flag check.', 'step': 1}, {'action': 'If holder +0x650 is null, return the zeroed output at once: no mutex operation, no inner query call.', 'step': 2}, {'action': 'Otherwise acquire the mutex at holder +0x658 via 0x606ca40, then re-read holder +0x650.', 'step': 3}, {'action': 'If the re-read value is null, release the mutex via 0x60d52f0 and return the zeroed output: the inner query is not called.', 'step': 4}, {'action': 'Otherwise call the inner query with (stack temp record, re-read flag value, key_struct, caller_arg, key16, pair16_stack).', 'step': 5}, {'action': 'Move the temp record into the output: int and tag copied, pointer moved; the temp slots are cleared to zero/null. The code then tests the pre-move output pointer for a conditional operator delete[] free, but that slot was zeroed at entry (step 1), so the free never fires on the normal path.', 'step': 6}, {'action': 'Release the mutex via 0x60d52f0 and return the output pointer. The returned pointer is disposed of by the caller, not by the twin (see callers).', 'step': 7}], 'bounded_question': 'What do the twin routines at 0x5d553c0 and 0x5d55520 do to their holder and output record, and which code calls them?', 'callers': [{'caller_fde': '0x5ea2e40..0x5ea3c83', 'holder_source': 'the object at caller rbx +0x2e0, null-gated (null skips the call)', 'key16_source': '16 bytes from the object at caller rbx +0x1d8 when non-null, else the default (pointer to the path string at 0x4376fd, zero second qword)', 'key_gate': 'the object at caller rbx +0x2e8, null-gated (null skips the call); its first dword seeds the key_struct', 'kind': 'direct call', 'pair16_source': 'first and second qwords of the object at caller rbx +0x1e0 when non-null, else (pointer to the path string at 0x4376fd, zero)', 'post_call': 'the caller frees the output pointer field when non-null (operator delete[]) and does not read the int/tag fields in the observed block', 'routine': '0x5d553c0', 'site': '0x5ea300a'}, {'caller_fde': '0x5ea85b0..0x5ea93f1', 'holder_source': 'the object at caller rbx +0x2e0, null-gated (null skips the call)', 'key16_source': '16 bytes from the object at caller rbx +0x1d8 when non-null, else the default (pointer to the path string at 0x4376fd, zero second qword)', 'key_gate': 'the object at caller rbx +0x2e8, null-gated (null skips the call); its first dword seeds the key_struct', 'kind': 'direct call', 'pair16_source': 'first and second qwords of the object at caller rbx +0x1e0 when non-null, else (pointer to the path string at 0x4376fd, zero)', 'post_call': 'the caller frees the output pointer field when non-null (operator delete[]) and does not read the int/tag fields in the observed block', 'routine': '0x5d55520', 'site': '0x5ea877a'}], 'census': {'conclusion': 'each twin is reached only by its single direct call site, never by data', 'method': 'executable-LOAD-segment exhaustive E8/E9 scan with objdump confirmation, reproduced by census.py and re-run inside verify.py', 'relative_relocations_mentioning_either_address': 0, 'stored_qwords_in_data_segments': [], 'twin_a_direct_calls': ['0x5ea300a'], 'twin_a_tail_jumps': [], 'twin_b_direct_calls': ['0x5ea877a'], 'twin_b_tail_jumps': []}, 'exception_path': {'canary': 'Both routines check the stack canary and call __stack_chk_fail on mismatch, on both the normal and cleanup paths.', 'cleanup_fragments': "Each twin has a landing-pad fragment that tests the output pointer field for a conditional operator delete[] free and rethrows via _Unwind_Resume; the fragment reached from the post-acquire region additionally releases the mutex first. Because the output was zeroed at entry, the cleanup free likewise cannot fire with a non-null pointer; the fragment's observable effects are the mutex release (post-acquire region) and the rethrow. The exact protected-range assignment of the two landing pads (pre-acquire vs post-acquire region) is recorded as unknown, not pinned."}, 'holder_layout': {'flag_slot': "+0x650: qword holding either null or the pointer passed as the inner query's second argument", 'mutex_slot': '+0x658: mutex object passed to the acquire routine 0x606ca40 and the release routine 0x60d52f0'}, 'observations_not_semantics': ['The two callers build byte-identical call setups (same stack offsets, same null gates, same post-call free); only the twin callee differs.', "The caller frees the returned pointer immediately and does not read the scalar fields in the observed block, so the observed consumer use is probe-style: the inner query's side effect on the holder under the mutex is the observable effect, and the returned triple is discarded.", "The twin's own conditional delete[] of the pre-move output pointer (normal path) and of the output pointer (cleanup path) never fires, because the output was zeroed at entry; the only disposal of the returned pointer that can fire is the caller's post-call free. A reading that credits the twin with freeing the previous output would be wrong.", 'The flag slot holds a pointer that the inner query receives as its second argument; whether the flag slot is itself a cache, a registry handle, or something else is not pinned.'], 'output_record': {'fields': [{'offset': '+0x00', 'source': 'inner query temp field +0x00', 'type': 'int32'}, {'offset': '+0x04', 'source': 'inner query temp field +0x04', 'type': 'uint16'}, {'offset': '+0x08', 'source': 'inner query temp field +0x08, moved (not copied); the conditional delete[] of the pre-move output pointer never fires because the slot was zeroed at entry; the caller frees the returned pointer', 'type': 'pointer'}], 'size_bytes': 16}, 'related_routines': {'mutex_acquire': '0x606ca40 (554 bytes, FDE 0x606ca40..0x606cc6a; already mapped by an open PR, referenced not re-pinned)', 'mutex_release': '0x60d52f0 (149 bytes, FDE 0x60d52f0..0x60d5385; already mapped by an open PR, referenced not re-pinned)', 'operator_delete_array': '0x63f0dc0 (PLT stub _ZdaPv, plain array delete, not the sized delete)'}, 'routines': [{'address': '0x5d553c0', 'cleanup_fragment': '0x5d5538e..0x5d553c0', 'fde': '0x5d553c0..0x5d554e4', 'inner_query': '0x61b21f0', 'inner_query_fde': '0x61b21f0..0x61b2738', 'inner_query_size_bytes': 1352, 'name': 'twin_a', 'size_bytes': 292}, {'address': '0x5d55520', 'cleanup_fragment': '0x5d554e4..0x5d55516', 'fde': '0x5d55520..0x5d55644', 'inner_query': '0x61b2760', 'inner_query_fde': '0x61b2760..0x61b2ca8', 'inner_query_size_bytes': 1352, 'name': 'twin_b', 'size_bytes': 292}], 'signature': {'caller_arg': "rcx: the caller's own incoming second argument, forwarded unchanged", 'holder': 'rsi: pointer to the holder object', 'key16': 'r8: pointer to a 16-byte key record', 'key_struct': "rdx: pointer to a caller-built struct whose first dword comes from the caller's [rbx+0x2e8] object", 'output': 'rdi: pointer to a 16-byte output record', 'pair16_stack': '16-byte stack argument forwarded unchanged to the inner query', 'returns': 'the output pointer (rdi on entry)'}, 'strings': [{'address': '0x4376fd', 'role': "default first qword for the key16 and pair16 arguments when the caller's source objects are null", 'value': '/home/ubuntu/hl/code_Mainnet/z_vendor/futures-channel/src/oneshot.rs'}], 'target': {'address_space': 'virtual addresses as objdump prints them; file offset = virtual address - 0x1000 within the executable LOAD segment (file offset 0x1418300, vaddr 0x1419300)', 'artifact': 'artifacts/node/115/hl-node', 'local_binary': 'work/hl-node-115.bin', 'provenance': 'provenance/artifacts.json', 'release': 'node #115', 'sha256': 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'}, 'task_id': 'RE-001', 'twin_identity': "The two routine bodies are instruction-identical except for their branch/call target addresses and the inner query callee (0x61b21f0 vs 0x61b2760); each routine's landing pads jump to its own cleanup fragment. Both inner queries are 1352 bytes. The pair reads as two instantiations of one guarded-query template.", 'unknowns': ['What either 1352-byte inner query (0x61b21f0, 0x61b2760) computes; both are described by call shape only.', 'The identity/type of the holder object and of the object at holder +0x650.', 'What the key_struct, caller_arg, key16 and pair16 arguments mean to the inner query.', 'Caller bodies beyond the call setups and the post-call free.', "The exact LSDA protected-range assignment of each twin's two landing pads."]}

def records_exact_mismatch(value):
    return None if value == EXPECTED_RECORDS_EXACT else 'records.json'

EXPECTED_CALLERS_EXACT = ['routine\tsite\tkind\tcaller_fde\tholder_source\tpost_call', '0x5d553c0\t0x5ea300a\tdirect call\t0x5ea2e40..0x5ea3c83\tcaller rbx+0x2e0 object, null-gated\tfrees output pointer field when non-null, scalar fields not read in observed block', '0x5d55520\t0x5ea877a\tdirect call\t0x5ea85b0..0x5ea93f1\tcaller rbx+0x2e0 object, null-gated\tfrees output pointer field when non-null, scalar fields not read in observed block']

def callers_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_CALLERS_EXACT else 'callers.tsv'

def main():
    _exact_dir = Path(__file__).resolve().parent
    if records_exact_mismatch(json.load(open(_exact_dir / 'records.json'))):
        raise AssertionError('records.json exact mismatch')
    if callers_exact_mismatch(open(_exact_dir / 'callers.tsv').read().splitlines()):
        raise AssertionError('callers.tsv exact mismatch')
    data = BIN.read_bytes()
    # 1. digest + provenance binding
    if hashlib.sha256(data).hexdigest() != DIGEST:
        fail("binary digest mismatch")
    prov = json.loads((ROOT / "provenance/artifacts.json").read_text())
    digests = [f["sha256"] for f in prov["files"]]
    if DIGEST not in digests:
        fail("digest not present in provenance/artifacts.json")
    # 2. manifest
    manifest = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    seen = {}
    for line in manifest:
        digest, name = line.split("  ")
        seen[name] = digest
    actual = {p.name for p in PACKET.iterdir() if p.name != "MANIFEST.sha256"}
    if set(seen) != actual:
        fail(f"manifest file set mismatch: {sorted(set(seen) ^ actual)}")
    for name, digest in seen.items():
        if hashlib.sha256((PACKET / name).read_bytes()).hexdigest() != digest:
            fail(f"manifest hash mismatch for {name}")
    # 3. excerpt + frames regeneration byte-for-byte
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run([sys.executable, str(PACKET / "export_excerpts.py"), tmp],
                       check=True, cwd=ROOT)
        for name in list(EXCERPTS) + ["frames.txt"]:
            if (Path(tmp) / name).read_bytes() != (PACKET / name).read_bytes():
                fail(f"regenerated {name} differs from packet copy")
    # 4. every excerpt instruction line byte-for-byte vs raw binary
    line_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)\t")
    total = 0
    for name, (start, end) in EXCERPTS.items():
        for line in (PACKET / name).read_text().splitlines():
            m = line_re.match(line)
            if not m:
                continue
            va = int(m.group(1), 16)
            raw = bytes.fromhex(m.group(2).replace(" ", ""))
            if not (start <= va < end):
                fail(f"{name}: line address 0x{va:x} outside range")
            if data[va - 0x1000: va - 0x1000 + len(raw)] != raw:
                fail(f"{name}: bytes mismatch at 0x{va:x}")
            total += 1
    print(f"excerpt instruction lines verified byte-for-byte: {total}")
    # 5. FDE lines present in fresh readelf output
    frames = subprocess.run(["readelf", "--debug-dump=frames", str(BIN)],
                            capture_output=True, text=True, check=True).stdout
    for fde in EXPECTED_FDES:
        if fde not in frames:
            fail(f"FDE {fde} missing from readelf output")
    if (PACKET / "frames.txt").read_text().count("FDE") != len(EXPECTED_FDES):
        fail("frames.txt line count mismatch")
    # 6. census
    found = {t: [] for t in EXPECTED_SITES}
    for off, base, size in EXEC:
        seg = data[off:off + size]
        for i in range(len(seg) - 5):
            op = seg[i]
            if op in (0xE8, 0xE9):
                rel = struct.unpack_from("<i", seg, i + 1)[0]
                tgt = base + i + 5 + rel
                if tgt in found:
                    found[tgt].append((base + i, op))
    for target, sites in EXPECTED_SITES.items():
        confirmed = []
        for va, op in found[target]:
            out = subprocess.run(
                ["objdump", "-d", f"--start-address={va:#x}",
                 f"--stop-address={va + 6:#x}", str(BIN)],
                capture_output=True, text=True).stdout
            for line in out.splitlines():
                if (f"{va:x}:" in line and f"{target:x}" in line
                        and ((op == 0xE8 and "call" in line)
                             or (op == 0xE9 and "jmp" in line))):
                    confirmed.append((va, "call" if op == 0xE8 else "jmp"))
        if confirmed != sites:
            fail(f"census mismatch for 0x{target:x}: {confirmed}")
        q = struct.pack("<Q", target)
        for off, base, size in DATA:
            if q in data[off:off + size]:
                fail(f"stored qword found for 0x{target:x}")
    relocs = subprocess.run(["readelf", "-r", str(BIN)],
                            capture_output=True, text=True).stdout
    for target in EXPECTED_SITES:
        if f"{target:x}" in relocs:
            fail(f"relocation mentions 0x{target:x}")
    if (PACKET / "relocations.txt").read_text() != "":
        fail("relocations.txt is not empty")
    # 7. records.json semantic-only
    records = json.loads((PACKET / "records.json").read_text())
    blob = json.dumps(records)
    for banned in ('"instructions"', '"mnemonic"', '"operands"'):
        if banned in blob:
            fail(f"records.json contains banned key {banned}")
    # 8. model spot checks
    spec = importlib.util.spec_from_file_location(
        "twin_model", ROOT / "tools/twin_guarded_query_553c0_55520_115.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    holder = mod.Holder(flag="flag-obj")
    out = mod.Triple(code=7, tag=3, ptr="stale")
    inner = lambda flag, ks, ca, k16, p16: mod.Triple(code=11, tag=5, ptr="new-ptr")
    result = mod.guarded_query(holder, out, inner, "ks", "ca", "k16", "p16")
    assert result is out and (out.code, out.tag, out.ptr) == (11, 5, "new-ptr"), "move failed"
    assert holder.ops == ["acquire", "inner", "release"], holder.ops
    assert holder.freed == [], holder.freed  # twin's conditional free never fires
    zero = mod.Triple(code=9, tag=9, ptr="p")
    mod.guarded_query(mod.Holder(flag=None), zero, inner, "ks", "ca", "k16", "p16")
    assert (zero.code, zero.tag, zero.ptr) == (0, 0, None), "flag-zero path failed"
    probe_holder = mod.Holder(flag="f")
    probe_out = mod.Triple()
    assert mod.probe_call(probe_holder, probe_out, inner, "ks", "ca", "k16", "p16") == "new-ptr"
    assert probe_holder.freed == ["new-ptr"], probe_holder.freed
    print("ALL CHECKS PASSED")


if __name__ == "__main__":
    main()
