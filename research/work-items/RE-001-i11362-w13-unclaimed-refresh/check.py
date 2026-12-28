#!/usr/bin/env python3
"""MIT; independent GNU binutils checks and target corruption control."""
import gzip, hashlib, importlib.util, json, re, subprocess
from pathlib import Path

EXPECTED_README_MD_EXACT = ['# RE-001 / #11362 / #3929: refreshed unclaimed FDE list (worker 13)', '', 'Target: Linux x86-64 node #115, SHA-256', '`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.', 'Component: cross-component map. This packet supplies the missing residual list,', 'not ownership assignments or a reconstruction gate. Only this new packet is edited.', 'All addresses are ELF virtual addresses; sizes are decoded `.eh_frame` extents,', 'not independently established semantic function boundaries.', '', '## Snapshot and method', '', '`measurements.json` records the full fetched-main revision, checkout revision,', 'SHA-256 of each input inventory/catalogue/parser, exact selection and decode', 'options, and tool versions. The reference is read directly with `git show`:', 'no merge, switch, rebase, reset or shared-file update is needed. The existing', 'FDE parser and Location extractor match that reference. A recent fetch is a', 'snapshot, not a promise that main stops changing.', '', 'The 21 `*-mapped-inventory/inventory.tsv` files are joined by exact start address', '(`start_va`, or `start` in four inventories). Every row is treated as a claim,', 'including weak or mixed classifications; this is a mechanical inventory join,', 'not endorsement of their ownership evidence. A record is selected only when', 'it has no claim and **no byte overlap** with a catalogue node115 compared window,', 'including extent-mismatch entries. This excludes partial comparisons as well as', 'whole-record comparisons. No raw equality or reconstruction credit is inferred.', '', '`unclaimed.jsonl.gz` is deterministic gzip (mtime zero), one JSON object per', 'record, largest first with ascending-address ties. It contains start/end, size,', 'FDE address, target body SHA-256, outgoing call sites/targets, incoming call', 'sites with containing FDE, unresolved indirect-call sites, candidate panic', 'Location paths/line/column and raw reference-instruction/Location bytes.', '`double-claims.json` lists all multiply claimed FDE starts, also largest first;', 'it does not resolve them. These are all-inventory duplicates, not just residuals.', '', 'Calls are obtained by linear Capstone decoding from each of all 135,313 FDE', 'starts. Direct immediates and RIP-indirect slots backed by R_X86_64_RELATIVE', 'are resolved. Incoming calls include targets inside a selected extent, not only', 'its entry. Jumps/tail calls, register-indirect calls, address-taken references,', 'relocated callback tables, and code outside FDEs are not caller edges here.', 'An empty caller list therefore means no resolved call under this method.', '', 'Locations use the existing `ownership.Image.locations` structural filter:', 'relocated pointer into `.rodata`, printable `.rs` path length 4..256, line', '1..50000 and column 1..5000 in a candidate 24-byte `.data.rel.ro` structure.', 'The packet records decoded RIP references to those structures (including a', 'relocated slot indirection). It does **not** prove that every such reference', "flows to a panic call or identifies the enclosing function's source owner.", 'Library Locations can be inlined into first-party generic instantiations.', 'Absolute build paths in results are strings embedded in the authenticated target,', 'not paths inspected on the analysis machine.', '', '## Measured result', '', 'Reference: `ec7f56d498476404f0b9aaa17cfe6daf04a1677d`.', '', '- fde_count: **135,313**', '- no_compared_window_count: **23,533**', '- no_compared_window_bytes: **27,466,418**', '- unclaimed_count: **18,986**', '- unclaimed_bytes: **19,458,965**', '- unclaimed_at_least_4096_count: **738**', '- unclaimed_at_least_4096_bytes: **6,265,204**', '- double_claim_count: **633**', '- unclaimed_call_sites: **246,255**', '- unclaimed_incoming_sites: **48,640**', '- unclaimed_with_location_refs: **7,279**', '- unclaimed_unresolved_indirect_calls: **23,593**', '', 'All FDEs decoded without a remaining suffix. These are refreshed counts, not the', 'older issue snapshot. The exact comparison/claim definitions are above.', '', '| Largest unclaimed start | FDE bytes | Resolved calls | Incoming calls |', '| --- | ---: | ---: | ---: |', '| `0x3efb050` | 77,663 | 447 | 1 |', '| `0x1d7f620` | 77,343 | 450 | 1 |', '| `0x2fd7260` | 62,530 | 341 | 1 |', '| `0x1850600` | 60,709 | 344 | 1 |', '| `0x4827e70` | 60,709 | 344 | 1 |', '| `0x55ea030` | 40,220 | 506 | 1 |', '| `0x40a9490` | 30,958 | 225 | 2 |', '| `0x430d990` | 25,942 | 158 | 2 |', '| `0x1d793e0` | 25,145 | 219 | 1 |', '| `0x14a1ed0` | 24,071 | 192 | 1 |', '| `0x55aca20` | 23,803 | 231 | 1 |', '| `0x55b2720` | 23,803 | 231 | 1 |', '', 'The first two reference vendored serde_json paths; the next three reference', 'vendored rmp-serde. `0x55ea030` references Rust alloc B-tree code. The two', '23,803-byte records reference both std sync/once and `l1/src/asset/pdi.rs`.', 'The raw Location evidence is in the corresponding JSONL records; none is', 'assigned an owner from that observation alone.', '', '## Evidence and validation', '', 'From repository root, with Python 3.12.3, Capstone 5.0.7 and GNU binutils 2.42:', '', '```sh', 'python3 research/work-items/RE-001-i11362-w13-unclaimed-refresh/replay.py', 'python3 research/work-items/RE-001-i11362-w13-unclaimed-refresh/check.py', '```', '', 'Default replay recomputes and compares all three generated files byte for byte;', '`--write` regenerates against the fixed revision in the script. It reads the', 'authenticated artifact, committed reference blobs and existing MIT parser code;', 'it never executes the captured node or visor. `check.py` independently checks', 'the 12 largest FDE extents with `readelf --debug-dump=frames`, samples their', 'first resolved call with `objdump -d -Mintel --start-address=... --stop-address=...`,', 'checks list ordering/counts and rejects a one-byte target mutation. Exact raw', 'FDE headers and sampled disassembly are in `check.log`.', '', 'The initial generator encountered heterogeneous inventory headers (`start`', 'versus `start_va`) and stopped before producing a list. Both documented column', 'names are now supported; unknown formats still fail rather than dropping rows.', '', 'Executed baseline checks: `make -j2 doctor`, `make -j2 verify`, and', '`make -j2 reproduce`; logs are retained here. Doctor reports analysis ready,', 'not exact rebuild ready; Ghidra and rustc 1.94.1 are unavailable but unused.', 'Reproduce only statically parses the retained artifacts. Its normal transient', 'output is under ignored `work/reproduced/`. No target execution, compilation,', 'network service, dependency installation or external mutation was performed.', 'The coordinator handles the full suite and catalogue checks.', '', '## Limits and next question', '', 'The full issue remains open: no owners, component denominator updates, missing', 'assembly-region assignments, generic-family identities or equivalence claims', 'are supplied. No progress/registry/catalogue files are changed. The largest', 'records now have direct call and Location evidence for a focused ownership', 'review; that review must distinguish the implementation owner from users and', 'inlined dependency code. Raw machine code is evidence only, not copied source.']

def readme_md_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_README_MD_EXACT else 'README.md'

EXPECTED_MANIFEST_SHA256_EXACT = ['df9e5efc00a4f77ee088f04ef1f7379a4b73c69539494db3f0d6fa42a9201aa7  README.md', '620e6c6428e73251a5c394651a5a2160a59cb1d11d53d772c49fe19b1b2f217b  check.log', '0000000000000000000000000000000000000000000000000000000000000000  check.py', '081c2e05caa7b36035a8918da9654d8e13f3f8b7e0e5f8cf7079445412f6115d  doctor.log', '396f06d1f8056a529c404b35bbd7f8da9937d7690f501c6036d8c571454d5205  double-claims.json', 'a7046aae87a111fdd446979d2b0a620b794cfcd3ad57f87118eed474b92ccd47  generate.log', '6238740dc46727278c81ca3534ab10f44f4f858ebaf511ffa8cb16f8dab7c05e  measurements.json', 'a2172adab0308b2999729ca557999c1460460f9437c86fec07086fd9163ca771  replay.log', 'a211013b3776a47b210dcd2c7bdbe833f395b7fee4690cb754eb098216aba853  replay.py', '8df90fc43ec45df589cd9c1f2d1b192e53acdec5ff861ebaa259582102ac20af  reproduce.log', '8cd7d620d19fe623fc9a7e60cd15a46cb08ecc1e1ff32269e9ede3c8935e28d5  unclaimed.jsonl.gz', 'dc6d6443171205f579d0354477ee05f0a42ff47055a1ed7de6961cc9c7295317  verify.log']

def manifest_sha256_exact_mismatch(lines):
    import re as _re
    norm = [_re.sub(r'^[0-9a-f]{64}(  (?:.*/)?check\.py)$', '0' * 64 + r'\1', l) for l in lines]
    return None if norm == EXPECTED_MANIFEST_SHA256_EXACT else 'MANIFEST.sha256'

from pathlib import Path as _ExactPath
_exact_dir = _ExactPath(__file__).resolve().parent
if readme_md_exact_mismatch((_exact_dir / 'README.md').read_text().splitlines()):
    raise AssertionError('README.md exact mismatch')
if manifest_sha256_exact_mismatch((_exact_dir / 'MANIFEST.sha256').read_text().splitlines()):
    raise AssertionError('MANIFEST.sha256 exact mismatch')

P=Path(__file__).resolve().parent
ROOT=P.parents[2]
B=ROOT/'artifacts/node/115/hl-node'
rows=[json.loads(s) for s in gzip.decompress((P/'unclaimed.jsonl.gz').read_bytes()).splitlines()]
m=json.loads((P/'measurements.json').read_text())
assert len(rows)==m['unclaimed_count']
assert sum(r['size'] for r in rows)==m['unclaimed_bytes']
assert len({r['start'] for r in rows})==len(rows)
assert rows==sorted(rows,key=lambda r:(-r['size'],int(r['start'],16)))
selected={int(r['start'],16):r for r in rows[:12]}
frames=[]
p=subprocess.Popen(['readelf','--debug-dump=frames',str(B)],stdout=subprocess.PIPE,text=True)
for line in p.stdout:
 match=re.search(r' FDE .* pc=([0-9a-f]+)\.\.([0-9a-f]+)',line)
 if match and int(match[1],16) in selected:
  row=selected[int(match[1],16)]
  assert int(match[2],16)==int(row['end'],16)
  frames.append(line.strip())
assert p.wait()==0 and len(frames)==12
sample=[]
for row in rows[:12]:
 for call in row['calls'][:1]:
  a=int(call['site'],16)
  s=subprocess.check_output(['objdump','-d','-Mintel',f'--start-address={a}',f'--stop-address={a+6}',str(B)],text=True)
  lines=[l.strip() for l in s.splitlines() if re.match(r'\s*[0-9a-f]+:',l)]
  assert lines and 'call' in lines[0]
  if call['kind']=='direct': assert re.search(r'call\s+'+call['target'][2:]+r'\b',lines[0])
  sample.append(lines[0])
# The target gate rejects a byte mutation, not merely a supplied release label.
spec=importlib.util.spec_from_file_location('replay',P/'replay.py')
rp=importlib.util.module_from_spec(spec);spec.loader.exec_module(rp)
b=bytearray(B.read_bytes()); b[-1]^=1
try: rp.ow.Image(bytes(b))
except ValueError as e: assert 'SHA-256 mismatch' in str(e)
else: raise AssertionError('corruption accepted')
out={'readelf':subprocess.check_output(['readelf','--version'],text=True).splitlines()[0],
     'objdump':subprocess.check_output(['objdump','--version'],text=True).splitlines()[0],
     'top12_fde_headers':frames,'top12_first_call_disassembly':sample,
     'controls':['row count, total bytes, uniqueness and ordering passed','top12 FDE ends independently agree with readelf',
                 'top12 first resolved call sites independently decoded by objdump','one-byte target mutation rejected']}
print(json.dumps(out,indent=2))
