#!/usr/bin/env python3
"""Replay one captured #115 fsync boundary statically; never execute the target."""
import hashlib
import json
from pathlib import Path
import struct
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
TARGET = 'artifacts/node/115/hl-node'
DIGEST = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
START, END = 0x6019690, 0x601976c


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sections(data):
    require(data[:7] == b'\x7fELF\x02\x01\x01', 'ELF64 little endian required')
    shoff = struct.unpack_from('<Q', data, 40)[0]
    size, count, names = struct.unpack_from('<HHH', data, 58)
    require(size == 64 and names < count, 'section table shape')
    rows = [struct.unpack_from('<IIQQQQIIQQ', data, shoff + i * size)
            for i in range(count)]
    n = rows[names]
    strings = data[n[4]:n[4] + n[5]]
    result = {}
    for row in rows:
        end = strings.index(b'\0', row[0])
        name = strings[row[0]:end].decode('ascii')
        require(name not in result, 'duplicate section')
        if row[1] != 8:
            require(row[4] + row[5] <= len(data), 'section out of file')
        result[name] = row
    return result


def code_checks(body):
    require(len(body) == END - START, 'boundary length')
    # Exact instruction encodings at aligned addresses, not substring searches.
    patterns = {
        0x6019699: '4889f5', 0x601969d: '4889fb',
        0x60196a4: '8b7e4c', 0x60196bc: '85c07838',
        0x60196c0: '31c0c703000000006689430448c7430800000000',
        0x60196e8: '4889d8', 0x60196f1: 'c3',
        0x6019705: '4889df8b08488d55284c89ee',
        0x6019715: '48b85768696c65206673',
        0x601971f: 'c644241b00', 0x6019724: '4889442410',
        0x6019729: '48c74424080b000000', 0x6019732: 'c744241773796e63',
    }
    for va, hexbytes in patterns.items():
        expected = bytes.fromhex(hexbytes)
        require(body[va - START:va - START + len(expected)] == expected,
                f'instruction mismatch at {va:#x}')
    calls = {}
    for va, dest in [(0x60196b7, 0x63f1640), (0x60196f8, 0x63f0ad0),
                     (0x601973a, 0x6018080), (0x6019751, 0x63f0d80),
                     (0x601975b, 0x63f0d70)]:
        offset = va - START
        require(body[offset] == 0xe8, 'direct call opcode')
        actual = va + 5 + struct.unpack_from('<i', body, offset + 1)[0]
        require(actual == dest, f'call destination at {va:#x}')
        calls[hex(va)] = hex(actual)
    return calls


def observe(data):
    sec = sections(data)
    def region(name):
        row = sec[name]
        return data[row[4]:row[4] + row[5]]
    def at(va, length, name):
        row = sec[name]
        require(row[3] <= va and va + length <= row[3] + row[5], 'VA outside section')
        off = row[4] + va - row[3]
        return data[off:off + length]
    text = sec['.text']
    require(text[2] & 4, 'boundary must be executable')
    body = at(START, END - START, '.text')
    calls = code_checks(body)
    fde = region('.eh_frame')[0x7550ec:0x75512c]
    length, cie_delta, pc_delta, extent = struct.unpack_from('<IIiI', fde)
    require(length == 0x3c and cie_delta == 0x24ec0, 'FDE header')
    fde_pc = sec['.eh_frame'][3] + 0x7550ec + 8 + pc_delta
    require((fde_pc, extent) == (START, END - START), 'FDE extent')
    cie_off = 0x7550ec + 4 - cie_delta
    require(cie_off == 0x730230, 'CIE coordinate')
    require(struct.unpack_from('<I', region('.eh_frame'), cie_off + 4)[0] == 0, 'CIE id')
    dynsym, dynstr = region('.dynsym'), region('.dynstr')
    matches = []
    rel = region('.rela.plt')
    for offset in range(0, len(rel), 24):
        got, info, addend = struct.unpack_from('<QQq', rel, offset)
        sym = info >> 32
        name_offset = struct.unpack_from('<I', dynsym, sym * 24)[0]
        name = dynstr[name_offset:dynstr.index(b'\0', name_offset)]
        if name == b'fsync':
            matches.append((got, info & 0xffffffff, addend, sym))
    require(matches == [(0x64ee770, 7, 0, 401)], 'fsync JUMP_SLOT')
    plt = at(0x63f1640, 6, '.plt')
    require(plt[:2] == b'\xff\x25', 'PLT jump')
    require(0x63f1646 + struct.unpack_from('<i', plt, 2)[0] == 0x64ee770, 'PLT to GOT')
    return {
        'target': TARGET, 'sha256': hashlib.sha256(data).hexdigest(),
        'start_va': hex(START), 'end_va_exclusive': hex(END),
        'file_offset': hex(text[4] + START - text[3]), 'bytes': len(body),
        'body_sha256': hashlib.sha256(body).hexdigest(),
        'fde_section_offset': '0x7550ec', 'cie_section_offset': hex(cie_off),
        'fde_sha256': hashlib.sha256(fde).hexdigest(), 'direct_calls': calls,
        'fsync_plt': '0x63f1640', 'fsync_got': '0x64ee770',
        'fsync_dynsym': 401, 'relocation_type': 'R_X86_64_JUMP_SLOT',
        'fd_source': '[entry_rsi+0x4c]', 'negative_branch': '0x60196f8',
        'error_helper': '0x6018080', 'error_literal': 'While fsync',
        'validated_boundaries': 1, 'gate_requested': False,
    }


EXPECTED_EVIDENCE_MD_EXACT = ['# RE-001: one node #115 native fsync argument/result boundary', '', '- Component: function-map research supporting storage/persistence (RE-009).', '- Target: Linux x86-64 node #115, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Repository baseline: `05bc2de303c05525b71e7e257426e741bc66a390`.', '- Status: static observations; ownership, source type names and helper semantics unresolved.', '- Scope: one FDE-backed boundary, not an fsync/fdatasync chooser or storage implementation.', '', '## Reproduce', '', 'From the repository root, with the pinned Git LFS artifact materialized:', '', '```sh', 'python3 research/work-items/RE-001-node115-file-durability-boundary/verify.py', 'python3 -m unittest discover -s tests -p test_node115_file_durability_boundary.py -v', 'objdump -d -w --start-address=0x6019690 --stop-address=0x601976c artifacts/node/115/hl-node', "readelf -W --debug-dump=frames artifacts/node/115/hl-node | grep -A14 '^007550ec'", '```', '', 'Observed local tools: Python 3.11.11 (GCC 12.2.0), GNU binutils 2.40,', "Linux x86-64 isolated runner. The verifier uses only Python's standard library;", 'it reads the capture, authenticates its full digest, parses ELF sections,', 'dynamic relocation/symbol/string tables, the selected FDE and aligned instruction', 'encodings. It does not execute the capture or invoke a network service.', '`boundary.json` records the exact body and FDE SHA-256 values and replay fields.', '`boundary.disasm.txt` is the original bounded GNU objdump output (220 target bytes),', 'not reconstructed source. Its nearest-symbol banner does not name this function.', '', '## Evidence', '', 'All instruction addresses below are image VAs, not runtime load addresses.', 'The ELF is PIE. `.text` VA/file mapping differs by `0x1000` here; the selected', 'VA interval `[0x6019690,0x601976c)` maps to file `[0x6018690,0x601876c)`.', 'The `.eh_frame` section-offset record `0x7550ec` (length field `0x3c`,', 'CIE `0x730230`) covers exactly that interval. GNU readelf independently reports:', '', '```text', '007550ec 000000000000003c 00024ec0 FDE cie=00730230 pc=0000000006019690..000000000601976c', '```', '', 'This is an unwind extent, not a claim of all reachable code or helper closure.', 'The exception landing path at `0x6019760` jumps outside the extent to', '`0x6019664`; that path is not analyzed further.', '', '### Descriptor and nonnegative return path', '', '- `0x6019699`: entry `rsi` saved in `rbp`; `0x601969d`: entry `rdi` saved in `rbx`.', '- `0x60196a4`: `edi = DWORD [entry_rsi+0x4c]`.', '- `0x60196b7`: direct call to `0x63f1640`, whose PLT indirect jump resolves', '  to GOT `0x64ee770`. `.rela.plt` binds that slot to dynsym 401, `fsync`,', '  through `R_X86_64_JUMP_SLOT` (addend zero).', '- `0x60196bc`: `test eax,eax`; `js` at `0x60196be` targets `0x60196f8`.', '  The actual predicate is negative versus nonnegative, not equality to zero.', '- On the nonnegative path, stores zero to DWORD `[rbx]`, WORD `[rbx+4]`,', '  and QWORD `[rbx+8]`. The normal epilogue returns `rbx` in `rax`.', '', 'The input is consistent with a descriptor-bearing object and an output object,', "but their source-level types and the zeroed fields' meanings are not established.", 'This packet does not implement or simulate a filesystem durability guarantee.', '', '### Negative return path', '', '- `0x60196f8`: direct call to `__errno_location@plt` at `0x63f0ad0`.', '- `0x6019708`: `ecx = DWORD [rax]`; `rdx = entry_rsi+0x28` at `0x601970a`;', '  `rdi = entry_rdi` and `rsi` references a local string object.', '- Immediate stores construct the 11-byte text `While fsync`, with a NUL', '  terminator and length 11. The overlapping little-endian stores are retained', '  in the excerpt; the verifier checks their exact encodings.', "- `0x601973a`: calls `0x6018080` with those arguments. The helper's behavior,", '  returned error representation, exception behavior and mutation of the output', '  are not inferred from its name or guessed from a reference implementation.', '- Cleanup calls `0x63f0d80` (objdump labels `_ZdlPvm@plt`) if the local string', '  storage differs, then rejoins the epilogue. The canary failure call is', '  `0x63f0d70` (`__stack_chk_fail@plt`). These two labels and the errno label', '  are disassembler observations; only the fsync PLT/GOT/dynsym chain is fully', '  parsed by this verifier. No helper-closure claim is made.', '', '## Implementation and controls', '', 'This is independently authored offline evidence tooling, not a Rust equivalent', 'or a source-reconstruction result. No copied inferred `can1357` code, normalized', 'byte matching, transplanted implementation bytes or build-identity claim.', 'No component, byte-coverage registry or progress gate is changed. Required', 'catalogue regeneration updates only generated work-item inventory counts in', 'README.md and docs/assets/research-progress.svg (559 to 560), not acceptance.', '', 'The local run executed 14 unittest methods and passed all 14 in 2.286 seconds.', 'The recorded target replay also exited zero. Controls mutate the descriptor', 'load, call displacement, negative branch, success stores, errno call, error', 'context, literal, helper call, FDE range, PLT displacement and relocation slot.', 'An additional method rejects ten altered evidence fields; target truncation', 'fails full-digest authentication. Low-level byte controls deliberately bypass', 'the full-digest layer to exercise the structural/instruction checks themselves.', 'They do not execute mutated binaries and do not claim robustness against every', 'malformed ELF. The exact verifier stdout is reproducible from `boundary.json`.', '', 'The first independent validation attempt passed make doctor and artifact,', 'import and packet verification, then stopped at a stale generated README.md', 'work-item count. `make catalogue` regenerated the README and SVG inventory', 'counts. These are historical setup results, not the final validation status.', '', 'A subsequent independent run, `aeea4dcd094343aa8d67012d5c22320e`, validated', 'corrected tree `d6ed0d1c772a20020176043603cdcac8b36b4cf3` against the pinned', 'repository baseline above. `make doctor`, `make verify catalogue-check`, and', '`make reproduce` exited zero. The independent scoped command', '`python3 -m unittest discover -s tests -p test_node115_file_durability_boundary.py`', 'passed all 14 tests in 2.616 seconds. Both proposed and unchanged-baseline', '`make test` runs timed out: exit -9, wall timeout, 980 reported tests each,', '3600.030 and 3600.085 seconds respectively, with no observed failures.', 'Neither global run completed; neither is a passing global-suite result.', 'Retained failure-detail streams are empty. `run-results.json` separates this', 'independent history from the original local receipt. Later exact-tree', 'publication validation, if any, is reported separately by the publisher;', 'these historical results do not attest a different tree or hosted CI.', '', '## Results and limitations', '', 'Validated denominator: one selected FDE extent, 220 bytes, five direct call', 'instructions within that extent, and one fsync import-resolution chain. This is', 'not an exhaustive caller count, component map, comparison percentage or gate.', 'An initial bounded static search found candidate raw call bytes for both', 'fsync and fdatasync; raw byte matches were not treated as aligned callers.', 'Only this selected aligned boundary was promoted to durable evidence.', '', 'Unknown: callers and dispatch/selector relationship, object ownership and', 'layouts beyond observed offsets, dependency provenance, error helper semantics,', 'exception cleanup closure and whole-node behavior. No node, visor or live-chain', 'execution occurred. RE-001 and RE-009 full-scope acceptance gates remain false.', '', "Next question: which actual aligned caller supplies this object's descriptor", 'and chooses this boundary rather than an fdatasync path? This packet does not', 'answer that question or request a gate for it.']

def evidence_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EVIDENCE_MD_EXACT else 'EVIDENCE.md'


def verify(data, expected):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if evidence_md_exact_mismatch(open(_exact_dir / 'EVIDENCE.md').read().splitlines()):
        raise AssertionError('EVIDENCE.md exact mismatch')
    require(hashlib.sha256(data).hexdigest() == DIGEST, 'target SHA-256')
    actual = observe(data)
    require(actual == expected, 'record differs from authenticated observation')
    return actual


if __name__ == '__main__':
    actual = verify((ROOT / TARGET).read_bytes(), json.loads((HERE / 'boundary.json').read_text()))
    print(json.dumps(actual, indent=2, sort_keys=True))
