# RE-009 #3923 ABCI checkpoint NonceSet value writers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference aa193c41c4. Does the NonceSet projection in the
[checkpoint sequence](../RE-009-i3923-abci-nonce-set-sequence/)
explain both newtype callees?

## Observations

All addresses are ELF VAs. 0x3c13960 selects 0x413dae0 at 0x3c14b6e.
That writer passes the row base, NonceSet at 0x459ca0 and length
eight. Its two calls select the following whole .text FDEs.

| Call | FDE, end exclusive | Array length | Iterator fold | Sequence end |
| --- | --- | --- | --- | --- |
| 0x413dd7b | 0x41a4c70..0x41a4e9c | 0x3d50270 | 0x450bb10 | 0x41acea0 |
| 0x413df14 | 0x41a3a60..0x41a3c8c | 0x3d50540 | 0x450ce90 | 0x41acd70 |

The .text E8/E9 rel32 scan finds just these two sites and the parent
decoder confirms both call instructions. No R_X86_64_RELATIVE value
selects either writer. This supports assigning these instantiations
to the ABCI checkpoint. Other indirect references remain possible.

At 0x41a4c8e the length-ten test and following comparisons recognize
_ExtStruct. 0x41a4e46 references expected tuple at 0x7c65df. On
the normal path 0x41a4cb5 tests the length at +24. 0x41a4cbe reads
capacity at +0 and 0x41a4cc1 reads the head at +16. The code wraps
the head, splits the range at capacity and computes two spans from
the pointer at +8 with scale eight. The empty case reaches 0x41a4ce9.
The iterator goes to 0x450bb10 at 0x41a4dc3.

## Interpretation and controls

A deque of eight-byte words explains the wrap and split. The earlier
BTreeSet probe established the enclosing writer but its two newtype
symbols were 1,124 and 1,378 bytes against 556. [nonce.rs](nonce.rs)
uses VecDeque<u64> and a single unobserved word to retain the key
at +40. The enclosing compiler symbol is byte-identical to the earlier
1,971-byte symbol. Neither outer comparison alone selects the container.

Both independent builds reproduce the 556-byte direct and buffered
writers. Changing the deque element to u32 preserves their extents
and breaks three fixed bytes in each. Adding one unobserved row word
preserves both writers and changes the outer symbol to 1,973 bytes.
Each fixed byte, every operand and both off-by-one extents are checked.

## Reproduce

The rebuild uses the token lock and MIT quote-token probe as in the
parent packet. Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7,
pyelftools 0.33. Release opt-level 3, overflow checks, ThinLTO,
16 CGUs, four jobs, -Csave-temps. serde 1.0.228, rmp 0.8.14 and
rmp-serde 1.3.0. Only inlining hints change in the local dependency
copy. Inline compound conversion and sequence element emission,
outline newtype dispatch and sequence end. Without the last hint,
the direct writer matched and the buffered writer was 750 bytes.
The fetch step is optional with a populated cache. No driver runs.

```sh
p=research/work-items/RE-009-i3923-abci-nonce-deque
objdump -d -Mintel --start-address=0x41a4c70 --stop-address=0x41a4e9c artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x41a3a60 --stop-address=0x41a3c8c artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/deque-a --fetch
python3 -B "$p/rebuild.py" work/deque-a
python3 -B "$p/rebuild.py" work/deque-b
python3 -B "$p/verify_deque.py" work/deque-a work/deque-b >work/deque.log
cmp "$p/offline.log" work/deque.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to the verifier. On the unregistered
base run `bash "$p/register.sh"` then `make catalogue`.

## Comparison and limits

[bodies.bin](bodies.bin) contains both STT_FUNC records ordered by
VA. Each matches 523 bytes raw, 520 of 520 outside four PLT32,
four GOTPCREL and one PC32 operand. Each operand has width four and
addend -4. All destinations, the error literal, placed CIE and FDE,
and 21 raw LSDA bytes per writer are checked. No vtable operand was
identified. The other four fixed matches listed in [offline.log](offline.log)
receive no credit. The parent already has a window.

[census.json](census.json) preserves both builds' common comparisons,
native bytes, relocations, frames, controls and deeper helper gaps.
Array length and sequence end match outside their slots. Both iterator
folds are 366 bytes against 619. Exact element type, deeper helper
placement, paths beyond the observed checkpoint and component identity
remain open. No gate change.
