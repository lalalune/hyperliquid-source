#!/usr/bin/env python3
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
TARGET=ROOT/"artifacts/node/115/hl-node"
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA=json.loads((Path(__file__).parent/"records.json").read_text())
EXPECTED_README_MD_EXACT = ['# RE-001: node #115 TLS context output publication', '', '- Target: Linux x86-64 `hl-node` #115, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Question: what concrete output relation is visible at the end of the', '  `0x5ce01f0` helper reached by the TLS-context transform?', '', 'The selected body reads the input tag byte at `rsi+0x8`, and its non-fast', 'path stages fields before the transform. On the selected publication path at', '`0x5ce06a0`, it stores the computed pointer in destination `rbx+0x8`, writes', 'the observed tag constant `3` at `rbx`, returns `rbx`, and follows the native', 'epilogue. This is an observation about bytes and register flow, not a source', 'enum name or runtime semantic claim.', '', '`verify.py` authenticates the full target and checks three exact windows in the', 'helper FDE. No captured code was executed or emulated; other exits and the', 'meaning of tag `3` remain unresolved.', '']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
     raise AssertionError('README.md exact mismatch')
 data=TARGET.read_bytes(); assert hashlib.sha256(data).hexdigest()==SHA==DATA["sha256"]
 assert len(DATA["windows"])==3
 for row in DATA["windows"]:
  raw=bytes.fromhex(row["bytes"]); va=int(row["va"],16); assert data[va-0x1000:va-0x1000+len(raw)]==raw
 excerpt=(Path(__file__).parent/"excerpts.objdump.txt").read_text()
 for marker in ("5ce0207","5ce023f","5ce06a0"): assert marker in excerpt
 print(json.dumps({"target_sha256":SHA,"windows_verified":3,"captured_code_executed_or_emulated":False},sort_keys=True))
if __name__=="__main__": main()
