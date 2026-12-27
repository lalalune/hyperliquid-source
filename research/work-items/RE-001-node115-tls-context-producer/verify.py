#!/usr/bin/env python3
import hashlib
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / "artifacts/node/115/hl-node"
SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA = json.loads((Path(__file__).parent / "records.json").read_text())

def elf_text_bytes(data, va, size):
    # The authenticated #115 .text PT_LOAD is file-backed at VA 0x1000.
    return data[int(va, 16) - 0x1000:int(va, 16) - 0x1000 + size]

EXPECTED_README_MD_EXACT = ['# RE-001: node #115 TLS context producer relation', '', '- Target: Linux x86-64 `hl-node` #115, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Question: what statically produces the `rsp+0xa0`/`rsp+0xa8` words consumed by', '  the TLS-handle installation mapped in the related context-install packet?', '- Scope: the two selected initialization branches in native FDE', '  `0x15d6fd0..0x15d8447`; no execution, ABI recovery, or runtime reachability.', '', '## Observations', '', 'Both branch copies load the same 16-byte source at `rsp+0x170` and store it at', '`rsp+0xa0`. Therefore the two qwords later read at `rsp+0xa0` and `rsp+0xa8`', 'are a direct stack-to-stack copy of the helper-produced temporary at', '`rsp+0x170`/`+0x178`:', '', '- the first branch reaches the copy at `0x15d7047..0x15d708e` after the', '  indirect helper call at `0x15d7026`;', '- the second branch reaches the byte-identical copy at `0x15d70d6..0x15d711d`', '  after the corresponding helper call at `0x15d70c2`.', '', 'The later installation reads those two qwords at `0x15d729f` and `0x15d72a7`,', 'then uses the second as the atomic-counter address at `0x15d72b9`. This packet', "does not assign semantic names to the helper output, prove the helper's ABI, or", 'claim that every producer of these stack words has been found.', '', '## Reproduction and limits', '', '`verify.py` authenticates the complete ELF, checks the four exact instruction', 'windows against the selected FDE, and verifies the retained objdump excerpt.', 'The captured binary is not executed or emulated. The remaining question is the', "callee's own write contract and the producer of its input at `rsp+0x510`.", '']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
    from pathlib import Path as _ExactPath
    import json as _exact_json
    _exact_dir = _ExactPath(__file__).resolve().parent
    if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
        raise AssertionError('README.md exact mismatch')
    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA == DATA["sha256"]
    assert DATA["fde"] == {"start": "0x15d6fd0", "end": "0x15d8447"}
    assert len(DATA["windows"]) == 4
    for row in DATA["windows"]:
        raw = bytes.fromhex(row["bytes"])
        assert elf_text_bytes(data, row["va"], len(raw)) == raw
    excerpt = (Path(__file__).parent / "excerpts.objdump.txt").read_text()
    assert "15d7047" in excerpt and "15d70d6" in excerpt
    assert "15d729f" in excerpt and "15d72b9" in excerpt
    print(json.dumps({"target_sha256": SHA, "windows_verified": 4,
                      "captured_code_executed_or_emulated": False}, sort_keys=True))

if __name__ == "__main__":
    main()
