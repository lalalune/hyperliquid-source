"""Static node115 file-advice boundary proof; never executes the captured target."""
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

TARGET = Path("artifacts/node/115/hl-node")
SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
START, END = 0x60214f0, 0x60215bc
BODY_SHA256 = "a569fba870c7340f340fa5da011a7ad5eaf13e1f1daaceb8ddcde875b0761352"
TABLE = 0x974298
DESTINATIONS = [0x6021578, 0x6021590, 0x60215a8, 0x6021548, 0x6021560]
BRANCHES = [0x6021584, 0x602159f, 0x60215b7, 0x6021557, 0x602156f]


def require(condition, message):
    if not condition:
        raise ValueError(message)


class Image:
    def __init__(self, data):
        self.data = data
        require(data[:6] == b"\x7fELF\x02\x01", "ELF64 little endian required")
        require(struct.unpack_from("<H", data, 18)[0] == 62, "x86-64 required")
        off = struct.unpack_from("<Q", data, 40)[0]
        size, count, names = struct.unpack_from("<HHH", data, 58)
        require(size == 64 and off + size * count <= len(data), "section table bounds")
        self.sections = [struct.unpack_from("<IIQQQQIIQQ", data, off + i * size) for i in range(count)]
        strings = self.raw(self.sections[names])
        self.named = {strings[s[0]:].split(b"\0", 1)[0].decode(): s for s in self.sections}

    def raw(self, section):
        off, size = section[4:6]
        require(off + size <= len(self.data), "section file bounds")
        return self.data[off:off + size]

    def offset(self, address, size):
        matches = [s for s in self.sections if s[1] != 8 and s[3] <= address and address + size <= s[3] + s[5]]
        require(len(matches) == 1, "unique file-backed VA mapping")
        s = matches[0]
        return s[4] + address - s[3]

    def at(self, address, size):
        off = self.offset(address, size)
        return self.data[off:off + size]


def structure(data):
    """Separate from authentication so corruption controls reach semantic checks."""
    image = Image(data)
    body = image.at(START, END - START)
    require(hashlib.sha256(body).hexdigest() == BODY_SHA256, "selected body changed")
    table = [TABLE + struct.unpack("<i", image.at(TABLE + i * 4, 4))[0] for i in range(5)]
    require(table == DESTINATIONS, "jump table destinations changed")
    for branch in BRANCHES:
        instruction = image.at(branch, 5)
        require(instruction[0] == 0xe9 and branch + 5 + struct.unpack_from("<i", instruction, 1)[0] == 0x601ed40, "advice tail edge changed")
    thunk = image.at(0x601ed40, 9)
    require(thunk[:5] == bytes.fromhex("f30f1efae9"), "thunk instruction changed")
    require(0x601ed49 + struct.unpack_from("<i", thunk, 5)[0] == 0x63f1680, "thunk destination changed")
    plt = image.at(0x63f1680, 6)
    require(plt[:2] == b"\xff\x25" and 0x63f1686 + struct.unpack_from("<i", plt, 2)[0] == 0x64ee790, "PLT slot changed")
    rela = image.named[".rela.plt"]
    symbols = image.sections[rela[6]]
    strings = image.raw(image.sections[symbols[6]])
    require(rela[9] == 24 and symbols[9] == 24, "ELF entry sizes")
    matches = []
    for off in range(0, rela[5], 24):
        slot, info, addend = struct.unpack_from("<QQq", data, rela[4] + off)
        if slot == 0x64ee790:
            sym = symbols[4] + (info >> 32) * 24
            name = struct.unpack_from("<I", data, sym)[0]
            matches.append((strings[name:].split(b"\0", 1)[0], info & 0xffffffff, addend))
    require(matches == [(b"posix_fadvise", 7, 0)], "unique posix_fadvise JUMP_SLOT")
    return {"function_va": [hex(START), hex(END)], "function_file_offsets": [image.offset(START, END - START), image.offset(START, END - START) + END - START], "function_bytes": END - START, "function_sha256": BODY_SHA256, "selector_to_advice": [{"selector": i, "advice": i, "destination": hex(DESTINATIONS[i]), "tail_jump": hex(BRANCHES[i]), "offset": 0, "length": 0} for i in range(5)], "thunk_va": "0x601ed40", "plt_va": "0x63f1680", "relocation_slot_va": "0x64ee790"}


EXPECTED_EVIDENCE_MD_EXACT = ['# RE-001: node115 bounded file-advice native boundary', '', '- Component ID: storage (prospective native dependency only; original crate ownership unresolved).', '- Target: node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Source/base commit: `05bc2de303c05525b71e7e257426e741bc66a390`.', '- Status: static observations; file-advice wrapper is an inferred descriptive label, not a recovered original symbol.', '- Included: one entire native FDE, its five table-selected advice legs and outgoing thunk/PLT/relocation chain.', '- Excluded: other callers, original source attribution, storage schema/replay, return semantics at callers, target execution and all gate completion.', '', '## Reproduce', '', 'From repository root, with the pinned artifact already materialized:', '', '```sh', 'python3 research/work-items/RE-001-node115-file-advice-boundary/verify.py', 'python3 -W error::ResourceWarning tests/test_node115_file_advice_boundary.py -v', '```', '', 'Observed environment: Python 3.11.11; GNU objdump/readelf (Debian Binutils) 2.40; Linux x86-64 isolated runner. The script reads ELF data, invokes `objdump -d -M intel --insn-width=16` for the selected range, and streams `readelf --debug-dump=frames --wide`. It never loads or executes node115. Outputs: `verified.json` and `verified-disassembly.txt`; exact objdump arguments are in JSON. Run/output hashes are recorded in `run-results.json`. No network, chain interaction, signing or paid data.', '', '## Evidence', '', 'The exact FDE is `[0x60214f0,0x60215bc)`, ELF virtual addresses, 204 bytes, mapped to file offsets `[100795632,100795836)`. Its SHA-256 is `a569fba870c7340f340fa5da011a7ad5eaf13e1f1daaceb8ddcde875b0761352`. Aligned decoding starts at the FDE entry and covers the entire range; 67 decoded instructions include padding.', '', 'The entry preserves the input selector from `esi` and object pointer from `rdi`. A vtable entry at offset 0x38 is compared with an unresolved pointer at 0x64eda08. The alternate path calls the loaded pointer, then rejoins the byte test. A nonzero byte at object+0x2c exits. The primary path loads a 32-bit value from object+0x28 into `edi`, bounds the selector to unsigned 0..4, and uses signed 32-bit offsets relative to table base 0x974298. Selectors outside that range return without this function issuing the file-advice call. The earlier virtual call can still have effects; this is not a no-side-effects claim.', '', 'All five table destinations are inside the selected FDE. Their legs set `ecx` to the matching selector value 0..4, clear `esi` and `edx`, restore the stack, then tail-jump to 0x601ed40. The thunk is an independently checked 9-byte ENDBR64/direct-jump sequence leading to PLT 0x63f1680. Its RIP-relative indirect jump uses slot 0x64ee790. Parsing `.rela.plt` and its linked symbol/string tables establishes one `R_X86_64_JUMP_SLOT` relocation at that slot naming `posix_fadvise`, addend 0. Thus the observed SysV argument tuple is `(object field at +0x28, 0, 0, selector)` for these legs; interpreting that field as an fd follows the imported ABI, not recovered source types.', '', 'There is no local instruction after the tail transfers to inspect or translate the imported return. No success/error behavior at higher callers is established. Early-return register contents are not assigned a recovered source-level meaning. Standard-library-looking objdump labels are nearest surviving symbols, NOT function names or source attribution.', '', '## Implementation and comparison', '', '`verify.py` and the test file are independently authored offline evidence tooling. No inferred can1357 source was read or copied. Imported artifact rights are unchanged; this packet contains bounded analytical disassembly, not a transplanted implementation or runnable node.', '', 'Authentication precedes structural verification. Corruption controls deliberately call the separate structural layer so target digest rejection cannot mask missing structural checks. They alter actual target bytes in memory: advice immediate, entry opcode, jump-table offset, thunk displacement, PLT displacement, relocation type, and ELF machine. The body-hash check detects the first two controls; it is not an independent behavioral model. Relocation, table and transfer checks operate on the corresponding mutated bytes. Positive proof uses the real pinned artifact and real binutils, not mocked decoding.', '', 'No Rust replacement, two-build comparison, runtime oracle or normalization mask is implemented or measured. Five advice legs over five selected table entries are validated, not five over all callers. Exploratory byte scanning found additional raw opcode candidates; these are NOT aligned-decoded or reported as a complete caller census. Public literal fadvise overlap queries returned no matching open/merged PR in saved selection evidence; integrated token/address grep returned no matches. Neither proves permanent exclusivity.', '', '## Results and limitations', '', 'Eight scoped tests pass: one authenticated full-range proof plus seven byte-corruption controls. Initial independent validation (`a62414a19ae54b8a8b802ed127b26fa2`) passed `make doctor` but stopped at `make verify catalogue-check`: artifact/import/packet verification passed, while the generated README inventory was stale. `make catalogue` regenerated only the README and progress SVG inventory count (559 to 560); the following `make catalogue-check` passed. No component gate changed. Historical independent validation `c2a96137c06d44308378599ac1db253d` subsequently checked regenerated tree `964d1f0d0de63f5f037edc8ba6b27350a7a27098` against base `05bc2de303c05525b71e7e257426e741bc66a390`, as published in PR #3365. `make doctor`, `make verify catalogue-check`, `make reproduce`, and the scoped unittest command all exited 0; the scoped command ran eight tests in 3.815 seconds elapsed. Proposed `make test` timed out after 3600.107 seconds and unchanged-base `make test` after 3600.086 seconds, each with 980 reported tests and no observed failures. Both global runs were incomplete, not passing full-suite results. This is the historical receipt for that exact tree, not validation of this later documentation correction; any subsequent independent validation is recorded separately in the publication receipt. Passing scoped tests alone is not approval or target equivalence. No progress catalogue or component gate is changed; all broader prerequisites remain unmet.', '', 'Next question: identify a real higher-level storage caller and determine how, if at all, its returned advice status is used. That work is outside this packet.']

def evidence_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EVIDENCE_MD_EXACT else 'EVIDENCE.md'


def verify(target=TARGET):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if evidence_md_exact_mismatch(open(_exact_dir / 'EVIDENCE.md').read().splitlines()):
        raise AssertionError('EVIDENCE.md exact mismatch')
    data = target.read_bytes()
    require(hashlib.sha256(data).hexdigest() == SHA256, "target digest mismatch")
    result = structure(data)
    command = ["objdump", "-d", "-M", "intel", "--insn-width=16", f"--start-address={START}", f"--stop-address={END}", str(target)]
    decoded = subprocess.check_output(command, text=True, timeout=15)
    image = Image(data)
    cursor = START
    instructions = 0
    for line in decoded.splitlines():
        m = re.match(r"\s*([0-9a-f]+):\s+((?:[0-9a-f]{2}\s+)+)", line)
        if m:
            require(int(m[1], 16) == cursor, "noncontiguous instruction decoding")
            raw = bytes.fromhex(m[2]); require(raw == image.at(cursor, len(raw)), "decoder bytes mismatch")
            cursor += len(raw); instructions += 1
    require(cursor == END and instructions > 0, "incomplete selected decoding")
    process = subprocess.Popen(["readelf", "--debug-dump=frames", "--wide", str(target)], stdout=subprocess.PIPE, text=True)
    found = []
    for line in process.stdout:
        m = re.search(r"FDE.*?pc=([0-9a-fA-F]+)\.\.([0-9a-fA-F]+)", line)
        if m and int(m[1], 16) <= START < int(m[2], 16):
            found.append(tuple(int(v, 16) for v in m.groups()))
    process.stdout.close()
    require(process.wait(timeout=15) == 0 and found == [(START, END)], "unique exact unwind FDE")
    result.update(target_sha256=SHA256, fde_matches=len(found), decoded_instructions=instructions, command=command)
    return result, decoded


if __name__ == "__main__":
    result, decoded = verify()
    out = Path(__file__).resolve().parent
    (out / "verified.json").write_text(json.dumps(result, indent=2) + "\n")
    (out / "verified-disassembly.txt").write_text(decoded)
    print(json.dumps(result, indent=2))
