# RE-006 #3915 · Book UserStateSerde cleanup calls

Linux x86-64 artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only. MIT. This extends the [six reader comparisons](../RE-006-book-user-state-194c500/)
at f4392875ed. No new FDE or helper credit. The earlier packet retains the
unlinked object hashes, incoming paths, CFI and LSDA, original masks and
25 failed predictions. See previous.json for the six intervening registrations.

## Observations

ELF VAs in hex, upper ends excluded. Each reader has 7,583 bytes. The
Result address comes from the still-masked reader field +0x1b68. A
conditional branch in that 68-byte routine leads to the 316-byte
state cleanup. All other columns are predicted from this chain.

| Reader | Result | State | Set | Optional map | Trigger map |
|---|---|---|---|---|---|
| 194c500..194e29f | 18860e0 | 18a9430 | 24722c0 | 188e880 | 1886ae0 |
| 1a31200..1a32f9f | 1886090 | 18a92f0 | 24722c0 | 188e800 | 1886a70 |
| 3157750..31594ef | 300d650 | 3031920 | 392f8e0 | 3016540 | 300e010 |
| 31a8300..31aa09f | 300d6a0 | 3031a60 | 392f8e0 | 30165c0 | 300e080 |
| 4a20980..4a2271f | 485aa40 | 487d3e0 | 5242f10 | 4863160 | 485b440 |
| 4c02160..4c03eff | 485a9f0 | 487d2a0 | 5242f10 | 48630e0 | 485b3d0 |

## Inference and checks

The names follow Rust monomorphizations. edges.py checks the symbol or
section at each PLT32 relocation in two post-ThinLTO builds. All offsets
in this paragraph are decimal field offsets. Result +7 (jno) leads to
State, whose +13 calls the BookOrderKey set destructor. State +73 and
+108 reference the same VecDeque and BTreeMap drops as Optional +35 and
+84. State +137 and +146 match Trigger +26 and +34 in the opposite
container order. The branches at +137, +84 and +26 are tail jumps.

Compare full FDEs to the paired helper bodies with only their original
four-byte ELF operand fields masked. State has 12 candidates, Optional
(123 bytes) has 12 and Trigger (108 bytes) has 24. Group State by all
five destinations above. For each observed State there are four peers
including itself and four candidates for each map with its required pair
of callees. Predict the map with the same rank by increasing VA as State
within its group. Rank preservation is a layout inference tested on
these readers. None of the 66 fields being predicted selects the group
or rank. Keep all three Result fields per reader masked.

The four State calls at +0xb90, +0xf34, +0x1bc3 and +0x1c26, four Set
calls at +0x4ee, +0xd2f, +0x1b4d and +0x1d8d, Optional +0x1b1b and
+0x1d4d and Trigger +0x1d38 all agree under S - 4 - P. This recovers
all 25 previously refuted operands and another 41. Raw agreement
moves from 43,472 unlinked to 44,898 in the previous packet to
45,137 of 45,498 bytes after 436 placements. Six relocation-qualified
readers, zero fully equal. Each alternate destination (other market
or other set group) fails. controls.log checks both length boundaries
and exact restoration of each preceding candidate by clearing only the
11 new fields. The linker also rejects a shift of eight per placement.

## Limits

The set destructor has 730 bytes with 14 differing non-field bytes.
At +67 and +428 the target moves rbx to rdi before clearing eax with
mov. Rust emits these independent moves in reverse order. The Result
error arm at 0x300d650 and 0x300d6a0 differs at +38 and +39 (add rdi,
0x10 versus a pointer load). Its early branch remains intact. No
instruction normalization, transitive equality or external ownership
claim. The 104 masks still include Result, map readers and literal U.
Final linkage, helper identity, data and whole-component gates stay open.

## Reproduction

Linux x86-64, Python 3.12.3 with Capstone 5.0.7 and pyelftools 0.33.
Use the locked Rust 1.95.0 paired builds from the previous packet.
They stop after object emission at unresolved _rjem_* symbols. Use
fresh work/i83/a and b when rebuilding. No generated executable runs.

```sh
p=research/work-items/RE-006-book-cleanup-194c500
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-006-book-user-state-194c500/build.sh
for tool in edges replay controls; do
  python3 -B "$p/$tool.py" >"work/i83/$tool.out"
done
cmp work/i83/edges.out "$p/edges.log"
cmp work/i83/replay.out "$p/offline.log"
cmp work/i83/controls.out "$p/controls.log"
python3 -B -m unittest tests.test_alt_state_decoders_115.BookUserStateDecoders tests.test_exchange_decoder_links_115
```

Use replay.py --write --register to regenerate via the RE-010 exchange
decoder registrar. Stage the new packet before make catalogue and run
make verify catalogue-check.
