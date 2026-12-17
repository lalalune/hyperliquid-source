# RE-007 #3920 · dex-registry · nested-dex-registry-008

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and evidence baseline `5b43092ef2a0c940c8779189425159777cd00627`.
All addresses are PIE link VAs. Question: how does a failed coin lookup
reach the enclosing result, and does every 0x156 take that path?

## Evidence

`src/dex-registry/identity/clearinghouses_names/app/Cargo.toml` links
dexreg_l1, dexreg_ext and tikv-jemallocator 0.6.0. The app keeps functions
live via black_box and discards the error via is_ok(). The ext error enum is
a layout adapter. The l1 get_by_coin / get_by_name functions supply the
lookup hypothesis. No app entry point or adapter is attributed to production.

The existing RE-007-node115-dex-registry-clearinghouses-identity packet lists
three displacement addresses. RE-010-node115-exchange-annotation and
RE-010-i3920-dex-registry-ownership-annotation-state-projection describe
lookup and successful projection. This packet follows the six failed-tag edges
through cleanup and reconstructs the destination byte map.

| Coin call | Asset call | Shared failure | Sentinel joins | Outer tag store |
|---|---|---|---|---|
| 0x2c48ec5 | 0x2c48f0c | 0x2c4a54e | 0x2c4a639 | 0x2c4a6d9 |
| 0x55ae285 | 0x55ae2cc | 0x55af90e | 0x55af9f9 | 0x55afa99 |
| 0x55b3f85 | 0x55b3fcc | 0x55b560e | 0x55b56f9 | 0x55b5799 |

Observed: the coin call through 0x64e7c60 reaches 0x446aef0 and its tail
jump through 0x64e6a68 reaches 0x446af70. For nonempty prefix, zero rows
(0x446af94) and scan exhaustion (0x446afbe) converge on a word store
0x156 at 0x446b015, bypassing the success pointer store at 0x446b007.
Each caller tests the word at rsp+0xf0 against 0x1a2 after both calls.
Either failure stages the same physical result buffer. The failed tag stays
in bx across cleanup and fails the repeated comparison. The verifier traces
individual byte origins through scalar and SIMD moves on both branches of
the rsp+0x310 zero test. The final store bytes are in offline.log.

| Source relative to rsp+0xf0 | Carrier across cleanup | Destination relative to rbp |
|---|---|---|
| 0..1 | bx | 0x10..0x11 |
| 2..7 | stack +0x40 | 0x12..0x17 |
| 8..15 | r14 | 0x18..0x1f |
| 16..31 | stack +0x50 | 0x20..0x2f |
| 32..111 | stack +0x250 | 0x30..0x7f |

The caller reloads rbp from rsp+0x20 (entry spill of rdi). It writes
byte 15 at rbp+0. The traced stores leave +1..+15 untouched. After two
successful lookups the row+0x378 sentinel equality instead sets bx=0x156
and jumps directly to cleanup, skipping both staging sequences.

Inference: the outer variant 15 embeds the 112-byte error carrier at +16.
For UnknownPdi only the tag is meaningful here. Physical copying does
not imply initialized payload, a valid pointer, or stable padding. A model
comparing all 112 bytes for semantic equality would overconstrain this case.

## Offline replay

Linux x86_64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 x86-64 Intel
detail mode. From repository root:

```sh
P=research/work-items/RE-007-node115-nested-dex-registry-008-proof
make doctor
make verify
python3 "$P/verify.py" > work/008-replay.log
diff -u "$P/offline.log" work/008-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier reads six actual .eh_frame ranges including CIE encoding,
four RELATIVE records and instruction-aligned control flow without masks.
It decodes each caller from its FDE start. Three controls change the
r14 store displacement from 0x18 to 0x20 in independent in-memory slices
after digest validation. All three still decode and fail byte provenance.

Limits: conditional on reaching each site, normal SysV returns, intact
saved output slot and cleanup respecting unrelated caller storage.
No whole-dispatch reachability, callee side effects, unwind paths, wire
encoding or subsequent output consumption proved. Next trace the outer
variant consumer. Static evidence only, zero new Rust windows, no build,
identity credit, registration or gate change.
