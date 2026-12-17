# RE-001 / #11358 / #3929: #115 RocksDB blob header decode in Rust

Component: storage / RocksDB data access. Worker 5, wave 12. Only this new
packet is changed. No gate or numerical reconstruction credit is requested.

Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The recovered function is `rocksdb::BlobLogHeader::DecodeFrom(Slice)`, ELF VA
`0x5db6160..0x5db627d` (285 bytes), file offset `0x5db5160`.
The gap is a complete independent Rust decoder with target-grounded failure
state behavior. This address already has a licensed C++ dependency attribution;
this packet does not claim to discover that attribution or add new coverage.

## Selection and scope

The exact base commit is retained in `base-commit.txt`.
The clean checkout was inspected and switched to `codex/next-twelve-5` from
`refs/remotes/coordinator/w12`. No fetch/pull/network or target execution occurred.
`AGENTS.md`, `CONTRIBUTING.md`, scope, tasks, REA and the progress header were read.
Doctor and verify passed before selection. Existing work was searched for
`BlobLogHeader`, `blob.log.header` and `5db6160` in packet Markdown and Rust
sources; no prior independent Rust recovery was found in that snapshot.
A subsequent constant-based search found the related existing
`src/node115-db/src/rocks_db/blob_record.rs::read_external_blob`: it validates
a whole ordinary uncompressed external blob, rejects TTL/nonzero expiration and
compression, and returns a value slice. It does not expose this complete
header decoder, decode arbitrary compression/TTL/expiration fields, or retain
the target decoder's partial header writes on error. This packet recovers
that missing primitive without changing or duplicating the whole-blob reader.
The existing `dep-native-libraries-01.json` record was inspected and copied as
one exact focused record, not pinned as an entire changing catalogue. The
seed-candidates file had no matching header/address entry. The previous
`ReadVarint32NonMmap` recovery was explicitly excluded.

This implements only decoding an already-read, bounded byte slice and its
header state and status code/message. File reads, blob values, decompression, footer
checksums, checkpoint installation and node integration are excluded.

## Observations from #115

`target.objdump.txt` is the complete function, without masking or truncation.
Trailing spaces emitted by objdump were removed from both disassembly text
files; all addresses, instruction bytes and operands are preserved.
`target.json` binds its body, four referenced strings and the precise FDE to
the authenticated ELF; replay reparses that FDE entry, not just an unwind start.

- `0x5db617f` checks length exactly 30. A failure leaves all header fields intact.
- `0x5db6185..0x5db618f` load/store little-endian version and column family before
  validating magic. Even bad magic changes those two fields.
- `0x5db6192` checks `0x00248f37`; `0x5db619e` checks version 1, in that order.
  Bad magic wins when both are invalid. Other fields remain unchanged on either
  error. The status constructor receives corruption code 2.
- `0x5db6240..0x5db625e` accept all 256 compression bytes, mask flag bit 0 for
  TTL, and load both expiration bounds as little-endian u64. Other flags,
  reversed expiration ranges and unknown compression values are not rejected.
- Header object writes are at offsets 0 (version), 4 (column family), 8
  (compression byte), 9 (TTL byte), 16 and 24 (expiration pair).
- On the observed C++ ABI, RDI is the status return storage, RSI the header,
  RDX the slice data and RCX its size. This is not the Rust candidate ABI.
- Error construction calls `0x61cf670`; stack-canary failure calls `0x63f0d70`.
  Error text addresses/lengths are preserved in `target.json`.

`caller-record.json` and `caller.objdump.txt` bind the focused
`BlobFileReader::ReadHeader` range `0x5db2650..0x5db293a`.
`caller.json` records its direct call to the decoder at `0x5db2728`.
Replay verifies the whole caller body hash and the relative call displacement.
This establishes a concrete RocksDB data-access caller, not first-party DB
wrapper ownership. Caller I/O and subsequent policy checks are not recovered.

## Implementation, references and assumptions

`candidate.rs` is independently authored MIT Rust. It uses a mutable header
and a three-variant error result, retaining partial updates on failure. The
CLI adapter prints the upstream status text to compare it with the reference;
it does not reconstruct C++ allocation, exception handling or Status layout.
There is no fabricated Cargo graph: the standalone std-only source is built
with installed `rustc +1.95.0 --edition=2021 -C opt-level=2 -C debuginfo=0`.

`reference.cc` is an MIT test adapter calling the unchanged local RocksDB
8.1.1 `db/blob/blob_log_format.cc` plus `util/status.cc`. `source-inputs.json`
pins the exact 40-file local source/header/license closure from compiler
`-MM`, verified on every replay. The imported files retain their upstream
Apache/GPL and LevelDB notices; no imported source is modified or duplicated.
The decoder label comes from the focused existing source-link record; fresh
instruction and data checks support the semantics stated above. The current
reference build is an oracle built from licensed source, not an execution of
captured target instructions. Matching it is not target runtime equivalence.

Memory assumption: a slice contains its declared length of accessible bytes,
and the header is a valid initialized object distinct from input storage.
Invalid lengths/content are tested; dangling pointers, aliasing with header
storage, allocator failure and stack-canary failure are outside this safe Rust
interface. Compression is retained as u8 so unknown values remain representable.

## Reproduce

From repository root, with the retained target and pinned local sources present:

```sh
python3 research/work-items/RE-001-i11358-w12n5-blob-header/replay.py
```

No arguments, network, Cargo downloads or captured execution are needed.
Requirements and actual versions are printed in `replay.log`: Rust 1.95.0,
GCC 13.3.0, binutils 2.42, Python 3.12.3, pyelftools 0.33 and capstone 5.0.7.
The script contains exact C++ compilation flags and the deterministic fixture
seed. All temporary builds and full raw fixture/reference/Rust streams remain
under ignored `.scratch/` in this packet. `comparison-samples.tsv` retains
representative raw rows; `replay.log` retains the comparator's complete summary
and hashes of the full streams. Only locally compiled adapters are executed.

`isolation.log` records two isolated copies, one with a deeper absolute path,
containing only this packet, the 40 pinned input files and the target ELF.
Both outputs matched the original replay byte-for-byte. Reproduce isolation:

```sh
python3 - <<'PY'
from pathlib import Path
import json, shutil, subprocess
root=Path.cwd()
p=root/'research/work-items/RE-001-i11358-w12n5-blob-header'
rel=p.relative_to(root)
for name in ['isolation-a','isolation-b/deeper']:
    q=p/'.scratch'/name
    q.mkdir(parents=True,exist_ok=True)
    shutil.copytree(p,q/rel,ignore=shutil.ignore_patterns('.scratch','__pycache__'),dirs_exist_ok=True)
    for f in [*json.loads((p/'source-inputs.json').read_text()),'artifacts/node/115/hl-node']:
        dst=q/f; dst.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(root/f,dst)
    out=subprocess.check_output(['python3',str(q/rel/'replay.py')],cwd=q,text=True)
    assert out==(p/'replay.log').read_text()
    print(name, 'PASS')
PY
```

## Results and limits

- 79,509 reference comparisons passed, checking status code/text and all six
  post-state fields. Groups: all flag/compression pairs; every byte value at
  each of 30 positions; lengths 0..64; bad magic/version precedence; expiration
  edges; deterministic valid and malformed data. Three explicit expected
  state/error anchors additionally passed.
- All five semantic mutations were rejected: accepting trailing bytes, wrong
  magic, wrong accepted version, interpreting all TTL bits, losing the partial
  column-family update. Target byte flip and target truncation were rejected.
- Two Rust builds were byte-identical. The complete compiled Rust decoder is
  64 bytes, SHA-256 `e17a0d88aab700775c446bab51bd3005ccb944a53579a35efb190b83e277a793`.
  The target is 285 bytes, SHA-256
  `9d45f8fc0c1d8506a37f714da0120903c667f178639c38927d93eadbb1c1ffb1`.
  Raw comparison is unequal. No normalization, padding or byte transplantation.
- Two isolated absolute-path replays passed, including all corruption controls.
- `doctor.log`, `reproduce.log` and `validation.log` preserve repository checks.
  The broad `make test` inventory was deliberately interrupted (exit 130); it
  was not completed and no full-suite pass is claimed. `make catalogue-check`
  failed (exit 2): existing `research/catalogue/byte-coverage.json` is stale.
  No shared catalogue was regenerated. `make doctor`, `make verify` and
  `make reproduce` passed.
  `python3 -m pytest -q tests/test_fde_extents.py tests/test_verify_packets.py`
  passed all 34 tests. Focused decoder tests
  are the replay comparisons above, not a substitute for that full inventory.

C++ Status/helper, ABI, allocator, canary, relocation/data-layout and whole-ELF
closure remain unresolved. No target execution, full database recovery, crash
restart, checkpoint restoration or integrated-node claim is made. Shared
implementation/catalogue/progress records are unchanged. The next bounded
question is the caller's policy on decoded header values and propagation of
file-read failures, with fresh target evidence before integration.
