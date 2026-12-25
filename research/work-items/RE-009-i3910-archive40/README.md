# RE-009 #3910 · Five serializers called by Storage

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [five prior rows](previous.json) and [repository inputs](inputs.sha256)
come from `49bd592fdcd0d9d4d4c80d981ad292c909b182c2`. Only the captured
ELF's static contents were used. Two Rust static archives were rebuilt
and inspected without executing either.

## Result

[All 2,333 text bytes](placed.bin) match with no masks. The comparison
improves raw agreement by 212 bytes in five existing intervals.
The unchanged [Storage reference check](../RE-009-i3910-storage-reference-check/verify.py)
still accepts 43 of 56 fields as matching referents. Its three writable
cells and ten differing functions remain open. Predicting a call address
does not establish the called function's implementation.

| ELF start | Rust specialization | Prior equal | Fixed bytes | Placed equal | Referents | FDE |
|---|---|---:|---:|---:|---:|---|
| 0x3d3f240 | FixedBytes<32> JSON | 217 | 215 | 239/239 | 5/6 | 0xe5d6f0 |
| 0x3d40850 | FixedBytes<20> JSON | 707 | 705 | 729/729 | 5/6 | 0xe5d904 |
| 0x4652d10 | Compact map, FixedBytes<32> | 417 | 414 | 458/458 | 10/11 | 0xeee570 |
| 0x465c560 | Compact map, U256 | 316 | 314 | 374/374 | 15/15 | 0xeef39c |
| 0x5af60d0 | BlockAndReceipts, MessagePack | 464 | 461 | 533/533 | 8/18 | 0xfcc5f0 |
| Total | | 2,121 | 2,109 | 2,333/2,333 | 43/56 | |

[Comparison records](comparison.json) include all prior differing offsets,
incoming calls and separate child comparisons. The four JSON functions stay
in `dep-vendored-crates-06.json` with two evm-rpc and two foundation labels.
The archive function stays in `fp-evm.json`. Their gains are respectively
143 dependency bytes and 69 first-party EVM bytes. No Storage interval,
data, milestone, whole-node or extra transitive credit is proposed.

A scan for E8/E9 transfers in the remaining text, confirmed at decoded
instruction boundaries inside FDEs, finds seven incoming sites. The contract
journal at 0x38dc850 calls the 32-byte key writer at operand +0x55. The slot
and account journals at 0x38dcca0 and 0x38dd130 call the address writer at
+0x5e and +0x59. The account writer calls the two map entries at +0x35c
and +0x234. Both the compact and named paths in the store at 0x5828a30
reach the 533-byte body at +0x225 and +0x2f7. The mask 0x1c800000 includes
kind 23. The named path writes 0x01000400 where the compact path writes
0x400. No dynamic RELATIVE entry targets these starts. The scan excludes
computed calls, missing FDEs and paths outside linear instruction decoding.

## Independent placement

These are post hoc structural hypotheses on a known target. The predictor
gets the five proposed starting addresses, the compiler functions,
[detached peer shapes](peers.json) and a view with all five bodies overwritten.
It also discards the five actual FDE descriptors. The solver never loads
the prior rows, measured text hashes, scores or an address table for the
five sets of operands. The original measured dossiers are consulted during
verification. [project40.py](project40.py) reproduces the peer projection
without its old addresses or classes. The [prediction trace](prediction.json)
records the witnesses, alternatives, selected destinations and signed bytes.

[Compiler records](compiler.json) contain unplaced STT_FUNC bytes and zero
words at 26 PLT32, 18 PC32 and 12 GOTPCREL fields. [solve40.py](solve40.py)
uses the actual addend −4 and computes S + A − P. S is the slot address
for GOT references. No operand is copied from a measured window. Each
complete old body with only those fields zeroed equals its ET_REL source.
The sorted header index and the end of each preceding FDE predict the
five header entries and five FDE addresses. The next FDE starts exactly at
the predicted end. Both neighbors select the same CIE. The Rust records
supply its contents, the range and all CFA programs. The 40 header bytes,
336 FDE bytes and shared 24-byte CIE at 0xca6ed8 match in full. None of
these five entries has a personality or LSDA.

### JSON

[json40.py](json40.py) groups 38 fields into 18 roles by relocation type
and compiled referent. The contract journal, slot journal and nonce map
entry have unique matches after excluding their own link fields. The
contract caller selects 0x4592490 among six const-hex copies. Its data,
SSSE3 and CPU detection references distinguish the hex paths. The cache
slot at 0x64dfa60 points to 0x6500098 in .bss. The unique detector at
0x5cadd50 uses the same slot at +0x654 and writes three successive words.
All three cache references retain class `cell`. Runtime contents are unknown.

The slot and contract writers each call a different 142-byte reserve at
their final line feed. The three calls of the nonce map entry all agree
on 0x43bd910. That map specialization determines both compact entries'
reserve calls among 35 normalized copies. The line-feed alternative
0x14cac50 remains in the trace. The slot writer also supplies the lower
hex formatter, locations, formatting data and two vtables. All four
dynamic method pointers match the compiled method shapes. The two 239-byte
Rust instances have equal bytes and unwind records but different formatter
symbols. Section 5 in the account object's CGU 05 shares the exact formatter
symbol of both map entries and the 729-byte writer. Section 3 is retained
in the capture. This selection assumes the same compact serializer family.

### Archive

[rmp40.py](rmp40.py) starts from the unique fixed-byte matches of three
other Rust serializers. ReadPrecompileInput and ReadPrecompileResult
independently agree on map length 0x57ce100, array length 0x57ceba0 and
string writer 0x57cf860. The check also distinguishes their MessagePack
marker constants. The JSON BlockAndReceipts peer supplies the five ordered
keys and lengths. The sink search imposes no expected address, byte size
or distance on any of the ten differing helper calls.

* The scan enumerates RIP-relative LEAs into literal occurrences in
  .rodata. `Reth115`, `cumulative_gas_used` and `receipt` have 7, 3
  and 22 disjoint FDE users. Key order, lengths and calls to the same
  sink family leave 0x5af7a60, 0x5b5dfe0 and 0x5af6860. The last also
  calls the selected receipt emitter and has two nil stores.
* Among all decoded direct users of those element emitters, 0x52d95a0
  and 0x527d2d0 each have three element transfers and an array-length
  call. Their loops advance by 40 and 288 bytes. These multiplicities
  and the unrolled layout are assumptions about this compiler output.
* Sixteen 219-byte L1Map wrappers match. Only the route from 0x4daa4e0
  via 0x527d660 and 0x527f000 emits two nested pair sequences and calls
  both typed precompile writers. Their calls and the 0x92 pair markers
  distinguish this route. The wrapper has a 56-byte deque stride.
* Two 780-byte address serializers and three 232-byte nil serializers
  match. The system sender and the common string helper select 0x4e2e850.
  Only 0x52f0080 calls both allocation paths shared by the system and
  primitive writers and emits the 0xc0 nil marker.

The [reference audit](records.json) retains all ten archive negatives.
Lengths in the new Rust build versus #115 are 713/735 for each length
writer, 1,270/1,201 for the five string calls, 762/253 for the block,
858/844 for receipts and 924/908 for system transactions. The earlier
[primary build](../RE-009-i3910-primary-followup/children.json) reached
242 and 27 bytes for block and system respectively. Its 8/18 result
is unchanged. These builds were evaluated separately. No helper body
from a different build replaces a direct dependency here.

## Replay

From the repository root with the verified artifact, Python 3.12,
Capstone and NumPy, run the static replay. The destination must be new.

```sh
p=research/work-items/RE-009-i3910-archive40
bash "$p/replay.sh" work/archive40-check
```

[offline.log](offline.log) records the three fills 00, 90 and cc. All five
bodies, header entries, FDEs and the shared CIE are hidden for each solve.
[Controls](controls.json) include one bit changed at each of the 2,333
text bytes and 400 unwind bytes, every shifted binding, altered compiler
metadata, false reference upgrades and redirected peers. The existing
`link_label` build changes `receipts` to `receiptz` while leaving all
533 parent bytes unchanged. The key check rejects it. [export40.py](export40.py)
emits proposals only, each preserving the exact prior_candidate.

For a separate compiler replay, use the saved offline build directories
from [journal-more](../RE-009-i3910-journal-more/build.sh) and
[archive-cross](../RE-009-i3910-archive-cross/build.sh). The supplied scripts
expect the prior source and dependency snapshots. The archive build's
historical build_mode.rs hash is listed in its own inputs and differs from
the later tree. The journal snapshot retains its patched liner and writer.
The [Rust pins](rust-inputs.sha256) identify the source roots, lockfiles and
explicit externs. Rebuilding transitive dependencies or changing paths can
change object digests. [capture.log](capture.log) records inspection of the
saved objects. [fresh.log](fresh.log) records a second compilation of both
roots on Linux, one pinned low-priority CPU with cached dependencies. Its
detached records including the object hashes and all unwind bytes were
identical. No behavior change, fixture result or production run is inferred.

```sh
python3 -B "$p/pins40.py" "$journal" "$archive" | cmp "$p/rust-inputs.sha256" -
bash "$p/rebuild.sh" "$journal" "$archive" work/archive40-objects
```
