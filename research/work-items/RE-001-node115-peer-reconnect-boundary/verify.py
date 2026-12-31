#!/usr/bin/env python3
"""Static node115 diagnostic-associated route: no captured code execution."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess

SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TARGET = Path("artifacts/node/115/hl-node")
START, END = 0x5a87930, 0x5a87a52
FDE = (0x5a82670, 0x5a89535)
DIAGNOSTIC = b"forward_client_blocks process_client_block_wire error, reconnecting to a new peer: "


def require(ok, label):
    if not ok:
        raise ValueError(label)


class Elf:
    def __init__(self, data):
        self.data = data
        require(data[:6] == b"\x7fELF\x02\x01", "ELF64 little-endian")
        phoff = struct.unpack_from("<Q", data, 32)[0]
        ents, count = struct.unpack_from("<HH", data, 54)
        self.loads = []
        for i in range(count):
            row = struct.unpack_from("<IIQQQQQQ", data, phoff + i * ents)
            if row[0] == 1:
                self.loads.append(row)
        shoff = struct.unpack_from("<Q", data, 40)[0]
        ents, count = struct.unpack_from("<HH", data, 58)
        self.relocations = {}
        self.relocation_offsets = {}
        for i in range(count):
            row = struct.unpack_from("<IIQQQQIIQQ", data, shoff + i * ents)
            if row[1] != 4:  # SHT_RELA
                continue
            require(row[9] == 24, "RELA entry size")
            for off in range(row[4], row[4] + row[5], 24):
                slot, info, addend = struct.unpack_from("<QQq", data, off)
                self.relocations[slot] = (info, addend)
                self.relocation_offsets[slot] = off

    def offset(self, va, size):
        hits = [row[2] + va - row[3] for row in self.loads
                if row[3] <= va and va + size <= row[3] + row[5]]
        require(len(hits) == 1, "unique file-backed VA")
        return hits[0]

    def at(self, va, size):
        off = self.offset(va, size)
        return self.data[off:off + size]


def authenticate(data):
    require(len(data) == 105896032, "target size")
    require(hashlib.sha256(data).hexdigest() == SHA256, "target digest")


def rip(elf, va, opcode):
    require(elf.at(va, len(opcode)) == opcode, "opcode " + hex(va))
    n = len(opcode) + 4
    return va + n + struct.unpack("<i", elf.at(va + len(opcode), 4))[0]


def verify_sites(elf):
    require(rip(elf, START, b"\x48\x8d\x05") == 0x445ff6, "diagnostic xref")
    require(elf.at(0x445ff6, 1) == bytes([83]), "diagnostic preceding byte")
    require(elf.at(0x445ff7, len(DIAGNOSTIC)) == DIAGNOSTIC, "diagnostic bytes")
    require(rip(elf, 0x5a879cb, b"\x48\x8d\x0d") == 0x64b9228, "Location xref")
    info, path_va = elf.relocations[0x64b9228]
    require(info == 8, "Location relative relocation")
    length, line, column = struct.unpack("<QII", elf.at(0x64b9230, 16))
    require((length, line, column) == (21, 254, 37), "Location fields")
    require(elf.at(path_va, length) == b"node/src/nv_stream.rs", "Location source path")
    require(rip(elf, 0x5a879e2, b"\xff\x15") == 0x64e0b18, "indirect call slot")
    require(elf.relocations[0x64e0b18] == (8, 22065936), "call relative relocation")
    require(rip(elf, 0x5a879f0, b"\xe8") == 0x5a4b050, "direct call")
    # Exact native opcode/immediate/displacement obligations, not an emulator.
    sites = {
        0x5a879f5: "66c783a60100000000",  # word owner+0x1a6 = 0
        0x5a879fe: "c683a801000000",      # byte owner+0x1a8 = 0
        0x5a87a05: "4c8bbb20010000",      # r15 = [owner+0x120]
        0x5a87a10: "b10131c0f0410fb04f10",  # first byte cmpxchg input
        0x5a87a20: "41c647680231c9b001f0410fb04f10",  # +0x68=2, release attempt
        0x5a87a35: "48b89a9999999999b93f",  # raw binary64 bits only
        0x5a87a3f: "488983b0010000",      # owner+0x1b0
        0x5a87a46: "c6834002000000",      # owner+0x240 = 0
    }
    for va, encoded in sites.items():
        expected = bytes.fromhex(encoded)
        require(elf.at(va, len(expected)) == expected, "native site " + hex(va))
    require(rip(elf, 0x5a87a1a, b"\x0f\x85") == 0x5a88a6d, "claim contention edge")
    require(rip(elf, 0x5a87a2f, b"\x0f\x85") == 0x5a88a80, "release contention edge")
    require(rip(elf, 0x5a87a4d, b"\xe9") == 0x5a8506f, "continuation edge")
    return {"source_association": "node/src/nv_stream.rs:254:37",
            "source_location_va": hex(0x64b9228),
            "indirect_call_slot": hex(0x64e0b18),
            "indirect_call_addend": hex(22065936),
            "native_obligation_groups": len(sites),
            "diagnostic_bytes": len(DIAGNOSTIC),
            "scope": "diagnostic-associated local stores and edges only"}


EXPECTED_EVIDENCE_MD_EXACT = ['# RE-001 / peer-protocol: node115 reconnect-diagnostic local boundary', '', '- Component: peer-protocol; bounded static coordinate finding, not an implementation.', '- Target: node115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, 105896032 bytes.', '- Source baseline: `05bc2de303c05525b71e7e257426e741bc66a390`.', '- Status: native byte/relocation/FDE observations; source association inferred from Location-shaped metadata. No runtime reachability or behavior proof.', '', '## Question and result', '', 'Locate one first-party reconnect-error diagnostic outside the known outbound', 'worker `[0x5a7f6f0,0x5a8024b)` and bind it to source-use metadata and local stores.', 'Native range `[0x5a82670,0x5a89535)` contains the diagnostic-associated excerpt', '`[0x5a87930,0x5a87a52)` (290 bytes). GNU readelf -wf supplies its unique FDE.', 'The excerpt is original target disassembly, not source code or executable fixture.', '', 'At `0x5a87930`, RIP-relative LEA selects `0x445ff6`. The next 83 bytes beginning', '`0x445ff7` read `forward_client_blocks process_client_block_wire error, reconnecting to a new peer: `.', 'The preceding byte is raw 83; no complete string-encoding format is recovered.', 'At `0x5a879cb`, LEA passes `0x64b9228` in RCX before an indirect call.', 'An R_X86_64_RELATIVE relocation at that slot points to `node/src/nv_stream.rs`;', 'the following length/u32/u32 are 21/254/37. This supports a source-use association', 'with `node/src/nv_stream.rs:254:37`, not ownership or the original function name.', 'The call at `0x5a879e2` uses slot `0x64e0b18` with its independently checked', 'relative addend; the next direct call is `0x5a4b050`. Helpers are not analyzed.', '', 'On normal helper return the excerpt zeroes word owner+0x1a6 and byte+0x1a8,', 'loads an object from owner+0x120, and attempts a byte CMPXCHG at object+0x10.', 'The non-contention arm stores object+0x68=2 before a second CMPXCHG. Its', 'non-contention continuation stores raw binary64 bits `0x3fb999999999999a` to', 'owner+0x1b0, clears byte owner+0x240, then jumps `0x5a8506f`. JNE targets', '`0x5a88a6d` and `0x5a88a80` are recorded but not analyzed. There is no claim', 'that the whole route holds a lock, that helpers return, or that these fields', 'have a recovered type, timing unit, peer identity or delivery guarantee.', '', '## Reproduce', '', 'From repository root, with authenticated LFS target present:', '', '```sh', 'python3 research/work-items/RE-001-node115-peer-reconnect-boundary/verify.py', 'python3 -m unittest discover -s tests -p test_node115_peer_reconnect_boundary.py -v', 'objdump -d -M intel --start-address=0x5a87930 --stop-address=0x5a87a52 artifacts/node/115/hl-node', 'readelf -wf artifacts/node/115/hl-node', '```', '', '`verified.json` records exact target/excerpt identities, file offset and observed', 'GNU readelf version. The retained excerpt was decoded with GNU objdump 2.40.', 'The independently authored verifier uses only Python stdlib and native readelf;', 'it parses ELF load mappings and RELA entries without repository helper imports.', 'It checks instruction operands, actual data, source Location fields, both call', 'identities, local stores and all three outgoing edges. It is not an emulator or', 'a semantic comparator. Exact-byte obligations bind observations to this target;', 'no normalization or cross-version equivalence is proposed.', '', 'Scoped tests require the real authenticated target (no skip/mock fallback).', 'Controls mutate real instruction displacement, diagnostic bytes, Location xref,', 'line metadata, store value, raw float immediate, continuation edge and relocation', 'types. Low-level mutation checks deliberately bypass whole-file hash rejection so', 'specific evidence checks must detect the corruption; a separate digest control', 'checks production identity rejection. Full native CLI replay checks actual FDE.', 'No mutated target is executed or written. Test outcomes are recorded below only', 'after execution. Independent required checks remain pending until controller', 'validation returns; this file is not a full-suite PASS receipt.', '', '## Overlap and useful limit', '', 'The FDE is already known to integrated input/limit/block-fill-writer, LU-grant,', 'bootstrap and gossip packets. This does not rediscover it. A focused integrated', 'work-item scan found no existing claim at this diagnostic/Location/store route;', 'the outbound-age-gates packet covers a disjoint FDE. Literal public reconnect', 'searches found no open work but do not prove semantic absence. Complete live', 'overlap is rechecked by the contribution controller before publication.', '', 'No Rust implementation, whole-function CFG, incoming error branch, contention', 'helper, jump continuation, source ownership, original build or full-node', 'equivalence is established. No target process, live chain, network, signing,', 'keys or paid data were used. No progress/catalogue gate changes. Newly authored', 'verifier/tests are project code; imported binary/disassembly retains upstream', 'rights. Next question: follow the existing reset continuation and incoming', 'carrier only after new scope/overlap checks; neither is claimed here.', '', '## Observed local proof', '', 'Execution `437b6326add8d4bbf01c7a22dca3ef24`: target verifier and initial', 'four scoped tests passed, command wall4.217s. Execution', '`9c0ae37fa7fa4f3c0332db33073318aa`: all five scoped tests including native', 'FDE replay passed (unittest4.096s, command4.317s). Eight real instruction/data', 'mutations, two relocation-type mutations and one identity mutation were', 'rejected. Native FDE replay is an unmutated external-tool check, not a', 'corruption control on unwind metadata. Excerpt file offset `0x5a86930`;', 'SHA-256 `c5e53989de7e3487a95e7458d42a86e74bd26ae22fcb01b9aeada610b5e3efb1`.', 'These are local observations only; required independent validation is pending.', '', '## Refreshed-baseline local replay', '', 'After supported source-materialization recovery, the unchanged verifier and scoped', 'corruption controls were replayed at pinned source baseline', '`0e70dfafd1ae86649a1660405b9110dbebe93050`. Exact commands, stdout, stderr and', 'exit codes are retained in `recovery-proof.json`. Both commands returned zero.', 'This is local static proof only, not an independent-validation receipt, full-suite', 'success or current-main overlap clearance. The original source baseline above', 'identifies discovery; this refreshed baseline identifies the new local replay.', 'No captured code was executed. Independent validation of the final refreshed', 'tree and current overlap clearance remain required before publication.']

def evidence_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EVIDENCE_MD_EXACT else 'EVIDENCE.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if evidence_md_exact_mismatch(open(_exact_dir / 'EVIDENCE.md').read().splitlines()):
        raise AssertionError('EVIDENCE.md exact mismatch')
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, default=TARGET)
    args = parser.parse_args()
    data = args.target.read_bytes()
    authenticate(data)
    elf = Elf(data)
    result = verify_sites(elf)
    frames = subprocess.run(["readelf", "-wf", str(args.target)],
                            check=True, text=True, capture_output=True, timeout=30).stdout
    ranges = [(int(a, 16), int(b, 16)) for a, b in
              re.findall(r"FDE .*?pc=([0-9a-f]+)\.\.([0-9a-f]+)", frames)]
    owners = [row for row in ranges if row[0] <= START and END <= row[1]]
    require(owners == [FDE], "unique native FDE")
    result.update({"target_sha256": SHA256, "target_bytes": len(data),
                   "fde": [hex(x) for x in FDE],
                   "excerpt_va": [hex(START), hex(END)],
                   "excerpt_file_offset": hex(elf.offset(START, END - START)),
                   "excerpt_bytes": END - START,
                   "excerpt_sha256": hashlib.sha256(elf.at(START, END - START)).hexdigest(),
                   "readelf_version": subprocess.check_output(["readelf", "--version"], text=True).splitlines()[0],
                   "captured_code_executed": False})
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
