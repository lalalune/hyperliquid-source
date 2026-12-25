# RE-007 #3916 · Oracle batch routing and checked mark scaling

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The complete 291-instruction FDE at ELF VA `[0x38bb870,0x38bbd6c)`,
file `[0x38ba870,0x38bad6c)`, matches an independent Rust symbol
outside ten four-byte compiler relocations. Only this FDE is proposed
for new coverage. No milestone or full-component gate is requested.

## Reproduce

Run at the repository root on x86_64-unknown-linux-gnu with the #115 ELF,
Rust 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32
and GNU readelf 2.42. Prepare the offline Cargo cache for the existing
[locked graph](../../../src/node115-risk-spot-keyed-refresh/Cargo.lock)
including tikv-jemallocator 0.6.0. Builds and tests write to `work/risk-batch`.

```sh
p=research/work-items/RE-007-risk-batch-115
mkdir -p work/risk-batch
(cd "$p" && sha256sum -c MANIFEST.sha256)
rustfmt +1.95.0 --edition 2021 --check "$p/batch.rs"
python3 -B "$p/verify.py" >work/risk-batch/replay.log
cmp "$p/offline.log" work/risk-batch/replay.log
```

## Evidence

- Change types: non-ui
- Proof of change: [verify.py](verify.py) rebuilds the [previous probe](../RE-007-risk-oracle-batch/)
  unchanged at 1,113 bytes. The [new Rust implementation](batch.rs) produces
  the full 1,276-byte [pre-link symbol](batch.bin) in two separate builds
  with identical extracted functions, relocations, constants and unwind data.
- Test results: The commands above passed on the reference tree plus this
  packet. Six [synthetic tests](controls.rs) passed under each of two
  collection representations. A second verifier run reproduced the log.
- Runtime logs: The [offline log](offline.log) includes every target instruction
  and both byte streams. The [records](records.json) retain hashes, FDEs,
  masks, call destinations, data bindings and negative results. Captured code
  was only read statically. Only independently authored tests ran the batch.

### Observed behavior

Call sites `0x2d194e5` and `0x5180f32` use slot `0x64e8080`. These are
examples. Tags 0, 1 and 2 iterate three vectors of index/word pairs.
Only tag 1 skips full-index hits in the map at receiver `+0x130`, using
either the deque search or inline tree traversal. Unsigned index modulo
10,000 selects a 96-byte row. An absent row skips evaluation. The prior
word comes from row offset 0, 32 or 64 by tag. All three tags scale the
word at **+32**. The sign-bit check, separate scale bound, signed IMUL
at `0x38bbb1e` and SETNO form an optional product. Failure leaves that
product absent and still calls `0x366e7a0`. Zero is a valid prior word.

The call passes receiver `+24` and a request at `RSP+0x48`. Relative
offsets 0/8 hold the product tag/payload, 16/17 the key tags, 24 the full
index, 32 the prior, 40 the metadata pointer, 48 the incoming word,
56 twelve copied bytes and 68 a flag. AL=2 skips the response. AL=0
suppresses insertion but still considers DL. The last DL other than 12
selects a single final call through `0x64e4ea8` to `0x4524e40`. The 24-byte
diagnostic at `0x646e440`, its RELATIVE pointer to `0x448ed3`, all 37 bytes
of `l1/src/clearinghouse/oracle/oracle.rs` and coordinates 335/25 agree
with the typed Rust argument and its own pointer relocation.

### Implementation and comparison

The MIT probe adapts the earlier Rust model with a separate iterator module,
staged request fields and explicit diagnostic data. The 256-codegen-unit
local ThinLTO profile gives identical batch code for `BTreeSet<Key>` and
`BTreeMap<Key, ()>`. The latter keeps the vacant entry callable so LLVM
materializes its returned entry. Four codegen units, cross-crate ThinLTO
and a compiler `noinline` attribute on the standard library's
`VacantEntry::insert_entry` preserve the observed out-of-line call at
`0x38bbc9f`. The verifier derives that symbol from the local build. The
log records all inlining/import thresholds and source-path remapping.
These are reproducible compiler choices. Original build flags remain unknown.

| FDE start | Function | Raw equal | Outside RELAs | CFI rows | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x38bb870 | batch | 1238/1276 | 1236/1236 | 16 | 44 |
| 0x45547e0 | deque search | 289/289 | 289/289 | 0 | 0 |
| 0x370c9e0 | vacant insertion | 243/267 | 243/243 | 10 | 0 |
| 0x38edac0 | tree drop | 825/849 | 825/825 | 24 | 16 |

The three helpers already have coverage. The local insert alone is 273
bytes and the 256-unit set profile still differs at 14 unmasked drop
offsets. The four-unit map build matches all four bodies simultaneously.
Each batch field has width four and addend −4. PLT32 occurs at offsets
543, 831, 1072, 1225 and 1266, PC32 at 1123, GOTPCREL at 1129, 1187,
1258 and 1272. Checks cover all nine call destinations including both
deallocation paths, cleanup panic and the `_Unwind_Resume` PLT slot.
Helper checks include their own RELAs, panic text and both Rust library
source locations. No vtable dispatch was observed in the batch.

CFI rows agree and both LSDAs match byte for byte. The batch and
drop object FDEs have four extra trailing DW_CFA_nop bytes each. Frame
lengths, CIE references, PC, LSDA and personality references depend on
placement. The verifier checks frame links separately and retains raw records.

### Controls and limits

The verifier rejects every single fixed-byte mutation, corruptions of all
40 object and 40 linked operand bytes, three GOT changes, truncation,
a missing RELA, two diagnostic changes and an LSDA change. Recompiling
with wrapping multiplication loses SETNO. Changing either selector or
scale source changes the code. Changing only line 335 to 336 preserves
the code and fails the data check. Tests include signed limits, missing
scales, a wrapped deque, multi-level trees, duplicate keys, maximum
unsigned index, status replacement and synthetic evaluator unwinding.

Type names, business units and unobserved receiver fields remain inferred.
The policy evaluator and final notification are opaque Rust ABI boundaries.
Their implementations, transitive helpers, final linker placement and
whole-ELF equivalence remain open. Next check how the
[evaluator](../RE-007-risk-oracle-margin-deviation/) consumes the optional
product and which response combinations it can actually return.
