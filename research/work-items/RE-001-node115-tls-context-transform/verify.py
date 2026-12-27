#!/usr/bin/env python3
import hashlib,json
from pathlib import Path
ROOT=Path(__file__).resolve().parents[3]
TARGET=ROOT/"artifacts/node/115/hl-node"
SHA="a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
DATA=json.loads((Path(__file__).parent/"records.json").read_text())
EXPECTED_README_MD_EXACT = ['# RE-001: node #115 TLS context transform boundary', '', '- Target: Linux x86-64 `hl-node` #115, SHA-256', '  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', '- Question: what bounded transform edge follows the helper target resolved in', '  the preceding TLS-context packet?', '', 'The body at `0x5cf9600` branches on its input tag at `rsi+0xe4`. On the', 'non-fast branch it stages the source fields into a scratch record, calls', '`0x5ce01f0` with destination `rsp+0x400` and source `rsp+0x70`, then reads the', 'result pair from `rsp+0x400/+0x408`. The fast branch instead reads the existing', 'pair at `rsi+0x8`. This records a concrete branch/call/data-flow boundary, not', 'a recovered type or ABI.', '', '`verify.py` authenticates the target and checks five exact windows against the', 'two native FDEs. No captured code was executed or emulated; deeper helper', 'semantics and runtime reachability remain unresolved.', '']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'


def main():
 from pathlib import Path as _ExactPath
 import json as _exact_json
 _exact_dir = _ExactPath(__file__).resolve().parent
 if readme_md_exact_mismatch(open(_exact_dir / 'README.md').read().splitlines()):
     raise AssertionError('README.md exact mismatch')
 data=TARGET.read_bytes()
 assert hashlib.sha256(data).hexdigest()==SHA==DATA["sha256"]
 assert len(DATA["windows"])==5
 for row in DATA["windows"]:
  raw=bytes.fromhex(row["bytes"]); va=int(row["va"],16)
  assert data[va-0x1000:va-0x1000+len(raw)]==raw
 excerpt=(Path(__file__).parent/"excerpts.objdump.txt").read_text()
 for marker in ("5cf9627","5cf9664","5cf96db","5ce01f0","5ce023f"):
  assert marker in excerpt
 print(json.dumps({"target_sha256":SHA,"windows_verified":5,"captured_code_executed_or_emulated":False},sort_keys=True))
if __name__=="__main__": main()
