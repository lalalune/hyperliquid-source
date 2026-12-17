# RE-015-alt-info-future-cleanup • #3921

Can the dispatcher predict the remaining unwind call in each of the
12 Info API Box::pin constructors? Linux x86-64 hl-node #115 at
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 27b8d7c8b. All addresses are unrebased ELF virtual addresses.

## Evidence

Decode the complete dispatcher FDE [0x29738e0, 0x2977559). At each
of 48 direct calls into the selected constructors, the returned pointer
is stored at RBX+0xd0 and a RIP-relative table address at RBX+0xd8.
For example 0x29758aa calls 0x297c880. The LEA at 0x29758b9 selects
0x6443250. Its RELATIVE pointers at +0 and +24 identify 0x29ef5f0
and 0x297fd00. The two middle words give size 64 and alignment 8.
Check both pointers against .eh_frame and the size and alignment against
the compiler allocation and error paths. All 17 uses of this constructor
agree on the first pointer.

Interpret each pair as a boxed future and its vtable. Predict that the
constructor's allocation failure cleanup calls the same destructor as
the completed box. Require every dispatcher site per constructor to agree.
The two bp_str bodies are identical before linking, yet their callers
identify different destructors for 0x29683d0 and 0x297cbc0. This rules
out using a single assignment keyed by the compiler symbol alone.

The Wave 3 ThinLTO harness supplies the original code and relocations.
The RE-012-i3921-info-api-reference-placements packet supplies the four
previous placements per method. Check its body hashes and apply S - P - 4
at each remaining R_X86_64_PLT32 call. Only then read and compare all
12 constructor bodies. linked-comparison.json retains input hashes, raw
differences, caller sites, vtable fields and linked hashes. linked.bin
contains the recomputed Rust output. A +8 shift at each field and a bit
flip at each call opcode break equality. Tests also reject conflicting
witnesses, an absent group, a layout mismatch and a corrupted pair store.

## Results and limitations

1,718 of 1,754 bytes previously agreed. All 1,754 now agree without
masks, adding 12 raw-equal windows and 36 equal bytes. No new extent
or gate. The ten destructors and the dispatcher receive no byte credit.
These observations do not establish LSDA coverage, the complete
request types or the behavior of the queries. Next resolve the inner
poll functions using the captured layout and output conventions.

## Offline replay

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7 and rustc 1.95.0 (59807616e). The existing release profile enables
ThinLTO, opt-level 3 and overflow checks. The harness has zero Rust tests.
The optional object check below compares the fresh compiler bodies and
relocation lists to Wave 3. Omit --object for archived replay. Use --write
to register the results. Only static reads of #115 are involved.

```sh
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR=$PWD/work/target-alt-abci
p=research/work-items/RE-015-alt-info-future-cleanup
w=research/work-items/RE-015-node115-stream-f-logic-wave3-byte-matches/harness
cargo +1.95.0 rustc --manifest-path "$w/Cargo.toml" -p mybin --bin mybin --release --offline --locked -- -C save-temps
cargo +1.95.0 test --offline --locked --release --manifest-path "$w/Cargo.toml"
python3 "$p/replay.py" --object "$CARGO_TARGET_DIR"/release/deps/mybin-*.mybin.*.o
python3 -m unittest -v tests/test_alt_info_future_cleanup_115.py tests/test_info_api_i3921_reference_placements_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
