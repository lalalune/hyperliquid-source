"""Checker for the RE-001-node115-gated-base-accessor-636c880 packet.

Usage (from the repository root):
    python3 research/work-items/RE-001-node115-gated-base-accessor-636c880/verify.py

Checks, in order: the work binary digest against the provenance entry;
MANIFEST.sha256 against every packet file; excerpt regeneration
byte-for-byte against a fresh objdump run; every excerpt instruction
byte-for-byte against the raw binary (objdump splits long instructions
across lines; continuations are accumulated); spot instructions
byte-for-byte; the FDE range in frames.txt against a fresh frame dump;
the relocation evidence (the single R_X86_64_RELATIVE record that
installs a pointer to the routine at .data.rel.ro slot 0x64ddc18, no
relocation whose offset falls inside the routine body, and the absence
of any relocation at the returned slot 0x64ddc20); the census
(0 direct calls, 0 tail jumps, exactly one stored qword at file offset
0x132eb0, exactly one RELATIVE addend, 0 internal transfers of every
kind); the trailing int3 padding; the semantic records; and the model
self-test. Prints ALL CHECKS PASSED on success, else raises.
"""

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path

PACKET = Path(__file__).resolve().parent
ROOT = PACKET.parents[2]
BINARY = ROOT / "work" / "hl-node-115.bin"
DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

ROUTINE_START, ROUTINE_STOP = 0x636C880, 0x636C8B3
WINDOWS = [("main.txt", ROUTINE_START, ROUTINE_STOP)]

SPOT_BYTES = {
    0x636C880: "f30f1efa",                 # endbr64
    0x636C884: "488d057b6d3a00",           # lea 0x6713606(%rip),%rax
    0x636C88B: "803800",                   # cmpb $0x0,(%rax)
    0x636C897: "803a01",                   # cmpb $0x1,(%rdx)
    0x636C89C: "4883f923",                 # cmp $0x23,%rcx
    0x636C8A2: "488d0577131700",           # lea 0x64ddc20(%rip),%rax
    0x636C8A9: "c3",                       # ret
    0x636C8B0: "31c0",                     # xor %eax,%eax
}

RELATIVE_SLOT = 0x64DDC18     # where the routine pointer is installed
RETURNED_CONST = 0x64DDC20    # the constant the routine returns
STORED_QWORD_OFFSET = 0x132EB0

EXPECTED_MANIFEST = {
    "README.md", "records.json", "main.txt", "frames.txt",
    "relocations.txt", "callers.tsv", "export_excerpts.py",
    "census.py", "verify.py", "model.py",
}

LINE_RE = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f ]+?)(?:\t(.*))?$")


def fail(message):
    raise AssertionError(message)


def check_digest():
    actual = hashlib.sha256(BINARY.read_bytes()).hexdigest()
    if actual != DIGEST:
        fail("digest mismatch: %s" % actual)
    provenance = json.loads((ROOT / "provenance" / "artifacts.json").read_text())
    entries = [f for f in provenance["files"]
               if f["path"] == "artifacts/node/115/hl-node"]
    if not entries or entries[0]["sha256"] != DIGEST:
        fail("provenance entry mismatch")


def check_manifest():
    lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
    if not lines:
        fail("empty manifest")
    seen = set()
    for line in lines:
        digest, name = line.split("  ", 1)
        seen.add(name)
        actual = hashlib.sha256((PACKET / name).read_bytes()).hexdigest()
        if actual != digest:
            fail("manifest mismatch for %s" % name)
    if seen != EXPECTED_MANIFEST:
        fail("manifest file set mismatch: %s" % sorted(seen))


def parse_excerpt(text):
    """Return [(address, bytes)] with split lines accumulated."""
    instructions = []
    for line in text.splitlines():
        match = LINE_RE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        raw = bytes.fromhex(match.group(2).strip())
        mnemonic = (match.group(3) or "").strip()
        if (not mnemonic and instructions
                and address == instructions[-1][0] + len(instructions[-1][1])):
            instructions[-1] = (instructions[-1][0],
                                instructions[-1][1] + raw)
        else:
            instructions.append((address, raw))
    return instructions


def seg_params(data):
    e_phoff = struct.unpack_from("<Q", data, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        (p_type, p_flags, p_offset, p_vaddr, _pp, p_filesz,
         _pm, _pa) = struct.unpack_from("<IIQQQQQQ", data, off)
        if p_type == 1 and p_flags & 1:
            return p_offset, p_vaddr, p_filesz
    fail("no executable LOAD segment")


def vaddr_bytes(data, vaddr, length):
    p_off, p_va, _sz = seg_params(data)
    start = vaddr - p_va + p_off
    return data[start:start + length]


def check_excerpts(data):
    for name, start, stop in WINDOWS:
        text = subprocess.run(
            ["objdump", "-d", "--start-address=%#x" % start,
             "--stop-address=%#x" % stop, "work/hl-node-115.bin"],
            capture_output=True, text=True, check=True, cwd=ROOT).stdout
        stored = (PACKET / name).read_text()
        if text != stored:
            fail("excerpt mismatch for %s" % name)
        for address, raw in parse_excerpt(stored):
            if vaddr_bytes(data, address, len(raw)) != raw:
                fail("excerpt instruction bytes differ at %#x" % address)


def check_spot(data):
    for address, hexbytes in SPOT_BYTES.items():
        want = bytes.fromhex(hexbytes)
        if vaddr_bytes(data, address, len(want)) != want:
            fail("spot byte mismatch at %#x" % address)


def check_padding(data):
    # Bytes between the final ret (0x636c8b3) and the next FDE
    # (0x636c8c0) must be int3 (0xcc) padding.
    pad = vaddr_bytes(data, ROUTINE_STOP, 0x636C8C0 - ROUTINE_STOP)
    if pad != b"\xcc" * len(pad):
        fail("trailing padding is not int3: %s" % pad.hex())


def check_frames():
    dump = subprocess.run(
        ["readelf", "--debug-dump=frames", "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    needed = "pc=000000000636c880..000000000636c8b3"
    if needed not in dump:
        fail("FDE range for the routine not found in a fresh frame dump")
    stored = (PACKET / "frames.txt").read_text()
    if needed not in stored:
        fail("frames.txt does not carry the routine FDE line")
    for line in stored.splitlines():
        line = line.strip()
        if line and line not in dump:
            fail("frames.txt line not present in a fresh dump: %s" % line)


def check_relocations(data):
    text = subprocess.run(["readelf", "-r", "work/hl-node-115.bin"],
                          capture_output=True, text=True,
                          check=True, cwd=ROOT).stdout
    rel_lines = [l for l in text.splitlines()
                 if "636c880" in l and "RELATIVE" in l]
    if len(rel_lines) != 1:
        fail("expected exactly one RELATIVE record for the routine, got %d"
             % len(rel_lines))
    if ("%x" % RELATIVE_SLOT) not in rel_lines[0].split()[0].lstrip("0"):
        fail("RELATIVE record installs the pointer at an unexpected slot: %s"
             % rel_lines[0])
    # No relocation whose r_offset lands inside the routine body.
    for line in text.splitlines():
        head = line.split()
        if not head:
            continue
        try:
            off = int(head[0], 16)
        except ValueError:
            continue
        if ROUTINE_START <= off < ROUTINE_STOP:
            fail("unexpected relocation inside the routine body at %#x" % off)
    # The returned slot carries no relocation of its own.
    for line in text.splitlines():
        head = line.split()
        if head:
            try:
                if int(head[0], 16) == RETURNED_CONST:
                    fail("returned slot %#x unexpectedly has a relocation"
                         % RETURNED_CONST)
            except ValueError:
                pass
    # relocations.txt must carry exactly the installing record.
    stored = (PACKET / "relocations.txt").read_text().strip().splitlines()
    if len(stored) != 1 or "636c880" not in stored[0] or "RELATIVE" not in stored[0]:
        fail("relocations.txt does not carry exactly the installing record")


def check_census(data):
    p_off, p_va, p_sz = seg_params(data)
    calls, jmps = [], []
    for off in range(p_off, p_off + p_sz - 5):
        op = data[off]
        if op not in (0xE8, 0xE9):
            continue
        rel = struct.unpack_from("<i", data, off + 1)[0]
        site = off - p_off + p_va
        if site + 5 + rel == ROUTINE_START:
            (calls if op == 0xE8 else jmps).append(site)
    if calls:
        fail("unexpected direct call sites: %s" % [hex(c) for c in calls])
    if jmps:
        fail("unexpected tail-jump sites: %s" % [hex(j) for j in jmps])
    qwords = [off for off in range(0, len(data) - 8, 8)
              if struct.unpack_from("<Q", data, off)[0] == ROUTINE_START]
    if qwords != [STORED_QWORD_OFFSET]:
        fail("stored-qword set mismatch: %s" % [hex(q) for q in qwords])
    # Internal control transfers: none leave the routine; no calls.
    dump = subprocess.run(
        ["objdump", "-d", "--start-address=%#x" % ROUTINE_START,
         "--stop-address=%#x" % ROUTINE_STOP, "work/hl-node-115.bin"],
        capture_output=True, text=True, check=True, cwd=ROOT).stdout
    for line in dump.splitlines():
        match = LINE_RE.match(line)
        if not match:
            continue
        mnemonic = (match.group(3) or "").strip()
        parts = mnemonic.split(None, 1)
        if not parts:
            continue
        opcode, operand = parts[0], (parts[1] if len(parts) > 1 else "")
        if opcode == "call":
            fail("unexpected call inside the routine: %s" % mnemonic)
        if opcode == "jmp":
            dest = operand.split()[0] if operand.split() else ""
            try:
                dest_value = int(dest, 16)
            except ValueError:
                dest_value = None
            if dest_value is None or not (ROUTINE_START <= dest_value < ROUTINE_STOP):
                fail("unexpected tail jump inside the routine: %s" % mnemonic)


def check_records():
    records = json.loads((PACKET / "records.json").read_text())
    if records["routine"]["address"] != "0x636c880":
        fail("records routine address mismatch")
    if records["routine"]["fde"] != "0x636c880..0x636c8b3":
        fail("records FDE mismatch")
    if records["artifact_sha256"] != DIGEST:
        fail("records digest mismatch")
    if records["returns_constant"]["address"] != "0x64ddc20":
        fail("records returned-constant mismatch")
    census = records["census"]
    if (census["direct_call_count"] != 0 or census["tail_jump_count"] != 0
            or census["relative_addends"] != 1
            or census["relative_slots"] != ["0x64ddc18"]):
        fail("records census mismatch")
    if records["writes"] != []:
        fail("records writes must be empty")


def check_model():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "accessor_model_636c880", PACKET / "model.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    count = module.self_test()
    if count <= 0:
        fail("model self-test ran no assertions")
    # Cross-check the constants the model names against records.json.
    if module.BASE != 0x64DDC20:
        fail("model BASE mismatch")
    if module.GATE_A_ADDR != 0x6713606 or module.GATE_B_ADDR != 0x6717690:
        fail("model gate addresses mismatch")
    return count


EXPECTED_README_MD_EXACT = ['# RE-001: node #115 gated base-pointer accessor 0x636c880', '', '## Bounded question', '', 'What does routine `0x636c880` (FDE `0x636c880..0x636c8b3`, 51 bytes)', 'return for a given index, which globals gate it, and what does it', 'leave unread?', '', '## Answer, pinned to the target', '', 'The routine takes an unsigned index in `rcx`, makes no calls, writes', 'nothing, reads exactly two fixed one-byte globals, and returns one', 'pointer in `rax`. The decision, in order:', '', '1. Read the byte at `0x6713606` (gate A, in `.bss`). The test is', '   `cmpb $0x0` + `je`: if the byte is `0`, return `NULL` (`0`). Gate B,', '   the index and the base pointer are never consulted on this path.', '2. Otherwise read the byte at `0x6717690` (gate B, in `.bss`). The test', '   is `cmpb $0x1` + `jne`: unless the byte is exactly `1`, return', '   `NULL`. Both tests are byte comparisons, so only the low 8 bits of', '   each global matter.', '3. Otherwise bounds-check the index with `cmp $0x23,%rcx` + `ja`', '   (unsigned above): if the index exceeds `0x23`, return `NULL`.', '4. Otherwise return the fixed pointer `0x64ddc20`. The index is never', '   used to scale or offset the result -- every in-range index', '   (`0..=0x23`, 36 values) yields the same constant pointer.', '', 'Reads, and nothing else:', '', '| address | width | section | role |', '| ------- | ----- | ------- | ---- |', '| `0x6713606` | 1 byte | `.bss` | gate A; `0` forces `NULL` (byte compare) |', '| `0x6717690` | 1 byte | `.bss` | gate B; must be exactly `1` or `NULL` (byte compare) |', '| `rcx` | 8 bytes | register | unsigned index; must be `<= 0x23` or `NULL`; never indexes the result |', '', 'The routine never writes memory, never makes a call, never reads any', 'offset derived from the index, and never reads the `.data.rel.ro` slot', 'it returns the address of. All three of its direct jumps land on the', 'in-body `NULL` block at `0x636c8b0`, so it has no tail jump out and no', 'landing-pad; the bytes after the final `ret` (`0x636c8b3..0x636c8c0`)', 'are `int3` (`0xcc`) padding, and the next FDE (`0x636c8c0..0x636c8f3`)', 'is a separate sibling routine.', '', '## How it is reached, and what it returns (site-only)', '', 'There is no direct `call` or tail `jmp` to this routine anywhere in the', 'executable segment. Instead a pointer to it is installed at load time:', "an `R_X86_64_RELATIVE` record (addend `0x636c880`) writes the routine's", 'address into `.data.rel.ro` slot `0x64ddc18`. The constant the routine', 'returns, `0x64ddc20`, is the very next qword -- 8 bytes after its own', 'pointer slot -- and that returned slot carries no relocation of its', 'own, so it is the address of inline data, not a stored pointer. The', 'layout of the enclosing record, as observed (not interpreted):', '', '| `.data.rel.ro` offset | content | evidence |', '| --------------------- | ------- | -------- |', '| `0x64ddc18` | `&routine` (`0x636c880`) | `R_X86_64_RELATIVE` addend `0x636c880` |', '| `0x64ddc20` | inline qword `1` (the address the routine returns) | no relocation |', '| `0x64ddc28` | `&0x4376fd` (into `.rodata`) | `R_X86_64_RELATIVE` addend `0x4376fd` |', '', '## Negative control: the sibling routine', '', 'The immediately following FDE, `0x636c8c0..0x636c8f3`, is the same', 'byte-gated shape with the same two gate globals but a different base', 'pointer (`0x64ddb80`) and a different index bound (`0xc3`); its pointer', 'is installed at `.data.rel.ro` slot `0x64ddb78`, again 8 bytes before', 'the pointer it returns. It is listed only to show that `0x636c880` is', 'one member of a family of gated accessors, each bound to its own base', 'and bound; its semantics are not characterised in this packet.', '', '## NOT claimed', '', 'What gate A, gate B or the index denote; what the returned pointer', '`0x64ddc20` or the inline data at it means; what consumes the returned', 'pointer (there is no direct site to attribute it to); the meaning of', 'the `.rodata` reference at `0x64ddc28`; and the semantics of the', 'sibling routine or any other family member. Behaviour on an index', 'whose unsigned value exceeds `0x23` is modelled as `NULL` (the `ja`', 'path), stated openly.', '', '## Evidence', '', '- Artifact: `artifacts/node/115/hl-node`, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`', '  (provenance/artifacts.json), materialised locally as', '  `work/hl-node-115.bin` with the same hash.', '- `main.txt`: the whole routine, verbatim, produced by', '  `objdump -d --start-address=0x636c880 --stop-address=0x636c8b3 work/hl-node-115.bin`.', '  The opening `endbr64` (bytes `f3 0f 1e fa`) is a genuine instruction', '  in the target, not a placeholder.', '- `records.json`: semantic records only (branches, reads, census,', '  descriptor context).', '- `frames.txt`: the FDE lines for the routine and its sibling.', '  `callers.tsv`: the single reference to the routine (the relocation', '  that installs its pointer); there are no direct call sites.', '  `relocations.txt`: the single `R_X86_64_RELATIVE` record that', '  installs the routine pointer at slot `0x64ddc18`.', '- Census method: the external call/jump census uses the exhaustive', '  executable-segment E8/E9 rel32 scan with objdump confirmation; it', '  finds zero direct sites. The 8-byte-stride stored-qword scan finds', '  exactly one occurrence of the routine address (file offset', '  `0x132eb0`, inside `.rela.dyn`), which is the addend of the', "  installing `RELATIVE` record. The routine's own control transfers", '  are classified from one linear disassembly of the whole range.', '- Model: `model.py` (inside this packet), a direct transcription of', '  the disassembly, with an enumerated `self_test()` (52 assertions).', '- `verify.py` re-checks the digest, the manifest, excerpt regeneration', '  byte-for-byte against a fresh objdump run, every excerpt instruction', '  byte-for-byte against the raw binary, spot instructions, the FDE', '  range, the relocation evidence, the empty in-body relocation set, the', '  absence of a relocation at the returned slot, the census, the int3', '  padding, the semantic records, and the model self-test. `census.py`', '  reproduces the census; `export_excerpts.py` regenerates `main.txt`.', '', '## Reproduce', '', 'Working directory: the repository root. Tools, all from this run:', '', '- GNU objdump (GNU Binutils for Debian) 2.44, invoked as', '  `objdump -d --start-address=0x636c880 --stop-address=0x636c8b3 work/hl-node-115.bin`', '- GNU readelf (GNU Binutils for Debian) 2.44, invoked as', '  `readelf --debug-dump=frames work/hl-node-115.bin` and', '  `readelf -r work/hl-node-115.bin`', '- Python 3 for `census.py`, `verify.py`, `export_excerpts.py` and', '  `model.py`', '- Input: `work/hl-node-115.bin`, SHA-256 as above (materialised from', '  `artifacts/node/115/hl-node` via `git lfs pull`); no execution of the', '  target binary, no network, no side effects beyond writing the packet', '  files listed in MANIFEST.sha256.', '', '## Verification scope and next step', '', "This packet's own checker (`verify.py`) and the model self-test are run", 'before submission and print `ALL CHECKS PASSED`. Repository-wide gates', '(`make verify`, `make test`, `make catalogue-check`) cover the whole', 'tree; their results and any pre-existing baseline conditions on this VM', 'are reported in the PR, not claimed here. The next question is what', 'gate A (`0x6713606`) and gate B (`0x6717690`) are set to and by whom --', '`0x6713606` is a known shared gate byte that appears in other #115', 'records -- and what reads the pointer this accessor returns, given that', 'it is reached only through the installed function pointer at', '`0x64ddc18`.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    data = BINARY.read_bytes()
    check_digest()
    check_manifest()
    check_excerpts(data)
    check_spot(data)
    check_padding(data)
    check_frames()
    check_relocations(data)
    check_census(data)
    check_records()
    model_assertions = check_model()
    print("ALL CHECKS PASSED (model self-test: %d assertions)" % model_assertions)


if __name__ == "__main__":
    sys.exit(main())
