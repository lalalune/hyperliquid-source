# Node 115: <btree_map::IntoIter<u64, Vec<Row>> as Drop>::drop (0x24842d0), unmatched same-extent candidate

Target: Linux x86-64 node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis only; the node is never executed. Issue 3910 (storage part p01). Component: foundation,
dependency rust-alloc (upstream alloc code instantiated for a first-party row type; not first-party credit).

## Result (partial)

The rebuild has the target length (379 B) and the same instructions at the same offsets. It is NOT equal:
2 bytes outside relocation fields differ. Both are the condition code of one branch: node 115 frees the
two inner Vec<[u8; 32]> buffers (at +0x58 and +0x178 of each row half) after test rsi,rsi + jle, the
rebuild after test rsi,rsi + je (+0xe4: 7e/74, +0x121: 0f 8e/0f 84). 365/379 bytes are raw equal, the 3
relocation fields cover 12 bytes, and all 3 bind: two calls to dying_next (registered window
node115-rust-vendor-w5-rust-alloc-2441210) and the sdallocx GOT slot 0x64df4a0, whose R_X86_64_RELATIVE
row points to the registered _rjem_sdallocx window node115-native-w3-tls-0320. See offline.log.

The window is registered as an unmatched same-extent candidate.

## What the code is (observed / inferred)

Observed: a loop over dying_next (0x2441210) that drops each value, a Vec of 0x278-byte rows, through
sdallocx; each row holds two halves with a u32 tag compared with 2 (an Option niche) and several
Vec<[u8; 32]> buffers (shl 5 sizes). Callers: 0x2bdf082 (inside 0x2bde720) and a tail jump from the
registered drop glue 0x2c91130 (an enum of this owning iterator or a VecDeque of 32-byte items).

Inferred: the value type is Vec<Row> with Row = 0x278 bytes, modelled in src/lib.rs with placeholder
names (Row, Sd, Hd, In, At). The model fixes layout and drop order, not the real field names. The owner
crate of Row is unknown (owners.tsv: callers disagree), so the window stays under foundation/rust-alloc
next to the dying_next window it calls.

## The open difference

jle means LLVM knew the inner cap load lies in [0, 2^63] (the niche value isize::MIN is possible), so
cap != 0 and cap != MIN folds into a signed cap > 0. The rebuild cap is a plain Vec cap
(range [0, isize::MAX]), so it tests cap != 0. Tried and worse (sizes in offline.log, more in the
storage-p01 worker notes): UnsafeCell<Option<Vec>> as variant field (variants/v23.rs, 395 B),
v5 with In as a struct (variants/v5.rs, 395 B), Option<Vec> as variant field (395 B, cmp MIN + test).
variants/v16.rs (379 B) is the step before the final model, with the At field niche still visible.

## Reproduce

    bash research/work-items/RE-009-node115-btree-intoiter-drop/build.sh OUT
    python3 research/work-items/RE-009-node115-btree-intoiter-drop/match.py --object OUT
    python3 research/work-items/RE-009-node115-btree-intoiter-drop/match.py --verify

build.sh uses rustc 1.95.0: the model as a codegen-units 4 rlib, then a thin-LTO bin with save-temps.
--verify needs no build. rebuilt.bin holds the object bytes as compiled; no field is filled from the
target. The rlib needs codegen-units 4: with 1 to 3 units rustc inlines Drop::drop into drop_in_place
and no standalone function exists. The rebuild calls an unprefixed sdallocx through a minimal
GlobalAlloc in src/main.rs; node 115 uses prefixed jemalloc, which only changes the GOT symbol name.
