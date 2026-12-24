# RE-005 #3912 · TWAP cancel suffix growth into the #115 permutation

Action-wire worker nested-action-wire-050. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Test base `35e1f98ed210f6f29a098700b47c42a10d8479a0` plus this packet.
Non-UI change confined to this explanation, MIT static verifier, raw
[offline.log](offline.log) and packet-relative manifest.

## Question and prior evidence

Can a growing suffix lose or reorder bytes before the first permutation?
The [typed reconstruction](../RE-005-node115-twap-cancel-signing-input/README.md)
uses a fixed array. Its oracle covers the logical message. The
[update proof](../RE-001-node115-part-foundation-24-proof/README.md)
starts with a supplied slice. Here the slice pointer itself changes, up to
twice, between writer success and update. We trace both growth families and
the resulting byte origins across that gap.

The parent production dependency named permutation resolves through
`src/node115-twap-cancel-signing-input/permutation-adapter/Cargo.toml`
to `src/node115-sponge-permutation/lib.rs`. The child test includes shared
vectors. There is no separate adapter body to register. The parent calls
permute on 25 little-endian lanes. The native counterpart on this path
is the call at 0x5cdae14 inside finalize.

At the test base the seed list is empty. In byte-coverage.json the four
growth FDEs and update, finalize and permutation each have zero unequal
raw bytes. The two registered serializers have 40/344 and 35/562 unequal
raw bytes respectively. Only 0x46abec0 supplies this path per the prior
writer analysis (including integer helper 0x3d517e0). No serializer
placement is inferred here. Coordinator candidate is behavioral evidence
for the unregistered 0x36aa9a0 caller, with no new byte membership.

## Observed successful paths

The verifier checks actual PC-relative .eh_frame starts and ranges against
the index and decodes eight complete bodies. It follows conditional branches
from the caller entry using constants for lengths, addresses and flags.
Each variable byte has a distinct origin. Numeric operations on unknown
bytes fail. The log records traversed call sites, direct or .rela.dyn
destinations, body hashes and selected raw instructions.

* Three reserve sites request 8, 20 and 8 bytes for nonce, vault payload
  and expiry. Three one-byte growth sites handle the two vault-marker
  branches and the expiry marker. The first family passes through
  0x43bd910 and 0x43bd550, the second through 0x141e080 and 0x141e0e0.
  Both converge through 0x64df588 on 0x635a7a0. On all tested growth
  paths the selected capacity is twice the old capacity. Stores at
  0x43bd97f and 0x141e0bd replace the pointer in the caller's vector.
* For a 23-byte map with no spare capacity and a vault, the nonce
  triggers 23 to 46. After nine suffix bytes the remaining 14 cannot
  hold the address, so capacity reaches 92. With both options present
  this gives 61 message bytes. The reload at 0x36aab2e supplies RSI
  through R12 and R14 supplies length at 0x36aabba.
* Map lengths are 21 fixed bytes plus widths from {1,2,3,5} and
  {1,2,3,5,9}. All 11 distinct lengths occur in the existing 665-row
  corpus. Crossing these with four option pairs and 0 through 38 spare
  bytes gives 1,716 conditional cases. At 38 even the longest suffix
  fits. Counts for zero, one and two moves are 682, 966 and 68.
  These counts describe the grid, not frequencies in node traffic.
* At the sole reached permutation edge all 200 bytes match the ordered
  map, reversed nonce, vault marker and optional address, optional zero
  and reversed expiry, domain 1, zero fill, byte 135 equal to 128 and
  64 zero capacity bytes. The six unspecified trailing context bytes
  remain unknown outside the lanes. Distinct opaque output bytes 0..31
  reach the caller spill at stack +0x120 before the free check.

## Assumptions and limits

The successful writer at 0x36b1600 is summarized with the established
map length and independent prefix bytes. Capacity is a parameter. Actual
writer capacity reachability remains open. Field names follow the typed
packet. Inputs use canonical discriminants. The allocator is inferred to
preserve live bytes on success. Every growth returns a fresh symbolic
address and invalidates the previous range. memcpy uses its import contract.
The permutation is opaque, with prior [state evidence](../RE-009-sponge-permutation-115/README.md).
This is bounded static data flow with selected instruction semantics,
no captured execution, allocator internals, failure/unwind proof, signing,
new compiled excerpt or whole-function match. The controls corrupt the
second copy and truncate the input vault separately. Both must fail at
the lane comparison. They test the verifier only.

## Offline replay

From repository root with Python 3, Capstone 5.0.7, pyelftools and the
indexed target, run the following commands.

```sh
p=research/work-items/RE-005-node115-nested-action-wire-050-proof
python3 "$p/verify.py" >work/050replay
cmp "$p/offline.log" work/050replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked -j2 --target-dir work/050target --manifest-path src/node115-twap-cancel-signing-input/Cargo.toml --workspace
```

Cargo passed 17 tests including four adapter tests. Initial make doctor
and make verify passed at 9da0be3d26039d97fba4942316d94fb25f859602
before Boat advanced main. Doctor reported exact rebuild readiness false.
An intermediate verifier run exited 137. Streaming the ELF and index
instead of retaining both files allowed replay to complete. No full suite
or gate change. The 50-open-PR limit and GitHub overlap check remain with
the integration reviewer under offline-only submission.
