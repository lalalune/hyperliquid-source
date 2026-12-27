"""Static wrapper relation only; never executes captured code."""
from pathlib import Path
import hashlib
import importlib.util
import json
import re
import struct
import subprocess

BASE = Path("research/work-items/RE-001-node115-vault-diagnostic")
spec = importlib.util.spec_from_file_location("vault_coordinates", BASE / "verify.py")
coordinates = importlib.util.module_from_spec(spec)
spec.loader.exec_module(coordinates)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def structural(data):
    binding = coordinates.structural(data)
    def at(va, size):
        offset = binding["instruction_file_offset"] + va - coordinates.XREF
        return data[offset:offset + size]
    def expect(va, raw, message):
        expected = bytes.fromhex(raw)
        require(at(va, len(expected)) == expected, message)

    # No path or stack adjustment is omitted between the Location load and call.
    expect(0x283c6b0, "534881eca00000004889d04989f24889fb48c7442418000000008b5210895424100f10000f2904244883ec08", "wrapper prelude")
    expect(0x283c6e3, "488d7c2438488d5424084c8d4c24204889ce31c94531c04153415250", "argument setup and push order")
    require(at(0x283c6ff, 1) == b"\xe8", "direct call opcode")
    target = 0x283c704 + struct.unpack("<i", at(0x283c700, 4))[0]
    require(target == 0x2c39ab0, "direct call destination")
    expect(0x283c704, "4883c420b00e66817c2430a201", "stack restoration and result comparison")
    require(at(0x283c711, 1) == b"\x74", "equal branch opcode")
    taken = 0x283c713 + struct.unpack("<b", at(0x283c712, 1))[0]
    require(taken == 0x283c75a, "equal branch destination")
    expect(0x283c713, "0f288424900000000f2943700f288424800000000f2943600f284424700f2943500f284424300f284c24400f285424500f285c24600f295b400f2953300f294b200f294310b00f", "non-equal payload projection and tag")
    expect(0x283c75a, "88034889d84881c4a00000005bc3", "shared tag store and return")
    return {
        "target_sha256": coordinates.DIGEST,
        "wrapper_fde": [hex(binding["start"]), hex(binding["end"])],
        "source": binding["source"], "line": binding["line"], "column": binding["column"],
        "location_va": hex(binding["location"]), "location_load_va": hex(binding["xref"]),
        "call_va": "0x283c6ff", "direct_target_va": hex(target),
        "location_stack_offset_at_callee_entry": "0x18",
        "output_pointer_setup_va": "0x283c6e3",
        "result_comparison_va": "0x283c70a", "result_word": "[restored rsp+0x30]",
        "comparison_immediate": "0x1a2", "equal_destination": hex(taken),
        "equal_output_tag": "0x0e", "non_equal_output_tag": "0x0f",
        "non_equal_copy": {"source_stack_offsets": [hex(x) for x in range(0x30, 0xa0, 0x10)],
                           "output_offsets": [hex(x) for x in range(0x10, 0x80, 0x10)], "bytes": 7 * 16},
        "validated_relations": 1, "selected_relation_denominator": 1,
        "limits": "Static argument placement and result projection only; no callee consumption, runtime reachability, accounting semantics, equivalence or completed gate."
    }


EXPECTED_EVIDENCE_MD_EXACT = ['# RE-001: node #115 vault diagnostic call/result handoff', '', '- Component ID: `vaults`; bounded additional RE-001 static function mapping.', '- Target: node #115 Linux x86-64, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, 105896032 bytes.', '- Source baseline: `a8a165e65d53abc1c996bcc9b609749529cfc41a`.', '- Claim status: static observations and explicit stack-offset inference; no recovered source.', "- Included: one existing diagnostic's immediate call and result projection. Excluded: helper consumption/closure, accounting, permissions, callers, execution and gate completion.", '', '## Reproduce', '', 'From repository root with the pinned LFS input materialized:', '', '```sh', 'python3 research/work-items/RE-001-node115-vault-result-handoff/verify.py', 'python3 -m unittest discover -s tests -p test_node115_vault_result_handoff.py -v', '```', '', 'Python standard library and GNU objdump only. Exact observed commands, tool versions, hashes, durations and exit codes are retained in RESULTS.json. The verifier reads the target as data and disassembles only the existing 184-byte wrapper range. No captured binary is executed. No downloads or network are needed.', '', '## Evidence', '', 'Coordinates are link-time ELF VAs. Reuse `../RE-001-node115-vault-diagnostic/verify.py` for PT_LOAD translation and the source/relocation/Location/CIE/FDE association. Its `selected.objdump.txt` already retains the complete `[0x283c6b0,0x283c768)` range; this packet does not claim new byte discovery or duplicate that excerpt. The source is `l1/src/action/vault_transfer.rs:27:18`; LEA `0x283c6dc` loads Location `0x643bb20` into r11.', '', "The new relation follows the complete instruction sequence from that load to direct call `0x283c6ff -> 0x2c39ab0`, and from the call to the wrapper return. Let P denote rsp after the prologue and before `sub rsp,8` at `0x283c6d8`. The output buffer LEA at `0x283c6e3` supplies P+0x30 in rdi. The three pushes are r11 (Location), r10, rax, followed by the call's return-address push. Consequently the Location is placed at callee-entry rsp+0x18. This proves placement, NOT consumption by the callee and NOT a recovered source-language argument number.", '', 'After the call, `add rsp,0x20` restores P. The word comparison at `0x283c70a` reads P+0x30, the same buffer address previously supplied in rdi, and compares it with `0x1a2`. The equal branch `0x283c711 -> 0x283c75a` skips the payload stores and leaves al=0x0e. The non-equal arm copies seven 16-byte chunks from stack P+0x30..0x90 into output rbx+0x10..0x70, then sets al=0x0f. Both reach the byte store `[rbx]=al` at `0x283c75a` and return rbx. These tags are not labelled success/error or assigned accounting meanings.', '', "The existing exchange packet `../RE-001-node115-loc-edge-2c39bfa/README.md` maps a DIFFERENT edge inside the direct callee. It does not prove that this wrapper's stack argument is read. Its helper range is contextual prior research, not independently revalidated helper closure here. The integrated native review already decoded this wrapper; this packet adds the bounded argument/result relation rather than claiming an undiscovered function.", '', '## Implementation and comparison', '', 'Independently authored additive Python verifier and real-input tests; reuse existing coordinate proof instead of copying it. The verifier validates the exact uninterrupted prelude, argument setup, call opcode/destination, stack restoration, comparison, branch predicate/destination, payload projection, tag store and epilogue. Native disassembly from the established FDE start checks selected instruction alignment. Corruption controls bypass the digest and assert the appropriate structural failure message. No implementation-equivalence comparison, source reconstruction, Cargo build, normalization masks or full helper analysis is implemented/measured.', '', '## Results and limitations', '', '`replay.json` reports one validated relation over one selected relation, not all vault code or a completion percentage. Local command results are in RESULTS.json; independent validation and repository-wide checks are separate and are not implied by local scoped success. No existing executable source or component/progress catalogue is changed. All gates remain incomplete. Next question: does callee `0x2c39ab0` read the stack-passed Location and which internal outcomes produce the observed word? That is unresolved and outside this packet.']

def evidence_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_EVIDENCE_MD_EXACT else 'EVIDENCE.md'


def verify(path=coordinates.TARGET):
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if evidence_md_exact_mismatch(open(_exact_dir / 'EVIDENCE.md').read().splitlines()):
        raise AssertionError('EVIDENCE.md exact mismatch')
    data = path.read_bytes()
    require(len(data) == 105896032 and hashlib.sha256(data).hexdigest() == coordinates.DIGEST, "target size/SHA256")
    result = structural(data)
    command = ["objdump", "-d", "-Mintel", "--start-address=0x283c6b0", "--stop-address=0x283c768", str(path)]
    native = subprocess.check_output(command, text=True, timeout=20)
    for address, instruction in [("283c6dc", "lea"), ("283c6ff", "call"), ("283c70a", "cmp"), ("283c711", "je"), ("283c75a", "mov")]:
        require(re.search(r"^\s*" + address + r":\s+(?:[0-9a-f]{2}\s+)+" + instruction + r"\s", native, re.M), "native aligned instruction " + address)
    result["native_command"] = command
    return result


if __name__ == "__main__":
    print(json.dumps(verify(), indent=2))
