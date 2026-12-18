# RE-009 #3910 · Compact account journal at 0x38dd130

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 99ca2fd252. Static ELF VAs with exclusive ends. Which fields does
the optional account journal emit, and when? This completes the frame
comparison for the three [store paths](../RE-009-i3923-abci-lthash-record/README.md).

## Evidence

The account store 0x3d49a60 calls rotating writer 0x452a200 at 0x3d49dbb.
Its call at 0x452a33c enters 0x38dd130..0x38dd6ce, FDE 0x121f1f8.
The [comparison](census.json) checks each E8 within its decoded FDE.
0x38dd14b selects capacity 128. The opening bracket store at 0x38dd176
precedes the address writer at 0x3d40850 on row+0. The store at 0x38dd21f
writes null. At 0x38dd22e the pointer at row+24 supplies the last element.

| Offset from that pointer | Omit when | Key VA | Field call → destination |
| --- | --- | --- | --- |
| 0 | 32 zero bytes | b at 0x7a03fb | 0x38dd363 → 0x465c560 |
| 64 | zero u64 | n at 0x7a0454 | 0x38dd3d2 → 0x4661d50 |
| 32 | empty-code hash | c at 0x7a145c | 0x38dd48b → 0x4652d10 |

Each key length is one. The first pass tests the two halves of the
balance at 0x38dd263 and compares the code hash against 0x4537f0 and
0x452020 at 0x38dd294 and 0x38dd2a2. The nonce comes from +64 at
0x38dd285. If all three are absent, 0x38dd303 closes the empty object.
The emission pass repeats the checks. Four immediates from 0x38dd3e8
encode the same c5d24601…5d85a470 constant. The nonce writer loads a
qword at 0x4661dac and calls 0x46ef580 at 0x4661dd0. Its reference at
0x46ef5a2 selects the complete 00 through 99 digit-pair table at 0x7d9d8e.
This supplies a concrete caller for the generic 0x4661d50 comparison.
The closing bracket at 0x38dd4e5 and LF at 0x38dd53a precede the call
to 0x14c37f0 at 0x38dd553 with the timestamp separate. Serialization
errors branch to cleanup at 0x38dd195 without that handoff.

## Implementation and comparison

[frame.rs](frame.rs) adapts the MIT [journal probe](../RE-009-i3910-journal-frames/)
and [compact layout](../RE-009-i3923-abci-lthash-write-link/linked.rs).
The inferred line is an array containing an address string, null, and
an object with optional balance (hex quantity), nonce (decimal integer)
and code hash (fixed hex). These names also fit the independent
[MessagePack visitor](../RE-009-i3910-account-visitor/). Unit models null.
The original type of that element and exact source syntax remain open.

A derived serializer passes the same tests but yields 1,439 bytes and
reuses the stack nonce. #115 reloads through the field pointer at
0x38dd37d and 0x38dd3b3. Explicit inline SerializeStruct code gives one
complete 1,438-byte STT_FUNC. Two fresh builds reproduced [offline.log](offline.log).
1,342 bytes agree raw. All 1,330 outside the 15 PLT32, seven GOTPCREL and
five PC32 fields agree. Each field is four bytes with addend −4.
[The verifier](census.py) checks call forms, repeated symbol bindings,
dynamic slots and compiler literal contents before placing each field
as destination minus field VA minus four. All 1,438 then agree. The
destinations use observed link addresses. Only the unplaced object in
[bodies.bin](bodies.bin) is registered, one relocation-qualified window,
zero raw-equal. No other indexed FDE of this length fits the unmasked
bytes. Shift, truncation, 1,438 single-byte flips and 27 destination
shifts are rejected. CFI agrees, CIE 0x103d604 agrees outside its
personality reference (target resolves to 0x5cad7b0), and all 48 LSDA
bytes at 0x2d0dc4 agree.

Both 142-byte reserve paths match after placement. Full helper sizes
(candidate/target) differ for b 241/374, n 361/352, c 319/458, address
5/729, I/O cleanup 170/206 and handoff 6/171. Address and handoff are
forwarders here. The packet checks the existing registry hashes for
those targets, credits none again and preserves the unmatched objects.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU binutils
2.42, rustc 1.95.0 (59807616e, LLVM 22.1.2). [build.sh](build.sh) uses
the locked node115-base, table-delete and reward-entry probes offline,
with the bytes 1.11.1 lock adjustment hash checked and serde_json 1.0.154.
The final staticlib uses opt-level 3, 16 CGUs, ThinLTO, overflow checks
and inline threshold 120. From the repository root with cached crates:

```sh
set -eu
p=research/work-items/RE-009-i3910-account-journal
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in a b; do
    bash "$p/build.sh" work/j75$i
    python3 -B "$p/census.py" work/j75$i >work/j75$i.replay
    cmp "$p/offline.log" work/j75$i.replay
done
```

Initial capture added --write, then --register and make catalogue.
Only independent Rust tests execute. Each variant checks layout, all
eight field subsets with zero and maximum integers, the zero hash,
growth beyond 128 bytes, and a one-bit change from the omitted hash.
Synthetic lines stay in work/. No gate change. The full denominator,
production build graph, recursive helper linkage, persisted snapshot
compatibility and durability remain open. Next compare the nonce
field helper with shared decimal and escape code in the same build.
