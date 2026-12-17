# RE-007 #3920 · Reserve request weight through the first clearinghouse

Does an independent Rust caller explain the complete lower-half dex-registry
closure FDE at ELF VA `0x2c69b70..0x2c69d35`? Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5138039666`. New MIT probe with the error projection adapted from
[RE-007 vote-event](../RE-007-node115-dex-registry-vote-event/probe/support/src/lib.rs).
The verifier uses that packet's FDE reader. No captured program ran.

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) covers two clean Rust 1.95.0 ThinLTO builds, corruption checks, four probe tests and the component tests on Linux x86-64. Reproduce from the repository root with the commands below.
- Proof of change: The full FDE was absent from the base registry. The new [unlinked body](body.bin) compares 396/453 bytes raw and 393/393 outside 15 four-byte RELA operands. [Records](records.json) include both hashes, raw differences, symbols, field offsets, addends, linked destinations and GOT resolutions. One relocation-qualified window, zero raw-equal windows and zero unmatched over this one FDE. No placement.
- Runtime logs: [offline.log](offline.log) includes the command, compiler, digest, caller bytes and results of changing one bit in each unmasked byte and each masked operand. The latter pass the mask-only comparison and fail the separate destination check.

```sh
p=research/work-items/RE-007-node115-dex-registry-charge
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$p/probe/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path src/dex-registry/Cargo.toml
objdump -d -Mintel --start-address=0x2c69b70 --stop-address=0x2c69d35 artifacts/node/115/hl-node
```

The verifier uses pyelftools 0.33 and Cargo release with overflow checks,
16 codegen units, `-C save-temps` and a source path remap to reproduce the
exact panic location. Each build has a fresh target directory. The complete
STT_FUNC must occupy its section and contain zeroes at every RELA field.
The optional `--prepare` mode requires no pre-existing overlap and emits
the two evidence files. Normal verification checks their registered hashes
and requires a unique interval across all shards.

## Observations

The [arm 66 handler](../RE-010-node115-reserve-weight-handlers/README.md)
calls this body at `0x285e2fa`. A second call at `0x2c0b8dd` passes the
same optional tail at payload +8. Both check return tag 0x1a2.
The state length at +0x7d0 gates the first pointer at +0x7c8.
On empty, the unwrap uses error 0x156, an equal 43-byte literal, a
112-byte, align-16 Debug vtable and `l1/src/dex_registry/clearinghouses.rs`
line 17 column 33. The verifier checks the source object data and node
relative relocations, including drop 0x44e0810 and formatter 0x46ef6d0.

The key is 20 bytes from the optional tail or the original user.
Lookup at `0x2c69be1` uses state +0x968 and returns null for the 0x36 exit.
The unsigned multiply by 500 at `0x2c69c0d` overflows to a tag-only 0x154.
The separate product guard rejects values at least 922337203685477580
with the same tag and a store at +8. The original user is still passed
to the balance and debit calls. Below the required balance the caller drops
0x34 and returns 0x35. Equality takes the success path. After the two
calls at `0x2c69c91` and `0x2c69ca9`, the result of lookup gains the
**unscaled** request at offset 0x28 with unsigned saturation. A plain
saturating add produced one conditional move in exploration. Explicit
carry handling reproduces both moves at +0x14f and +0x153.

## Limits

Names and types are projections. Mutable references model observed copies.
The optional recipient and fee interpretation are inferred from the caller
and access pattern. The stand-ins expose the call ABI for testing. They
do not establish the underlying map, balance computation, posting semantics
or original error variants. The distinct generic error layouts keep the
drop sites separate. No helper, standard library, caller or upper-half
window earns credit. The unwind resume PLT stub resolves through its
named GOT jump slot. Landing pad code is included, LSDA identity is open.

The closure list at the base had 51 of 148 lower starts in the registry
across allocations. This adds one. These counts measure presence alone.
Whole-component ownership, data, helper and identity gates remain open.
Next check the lookup's multi-entry path against its single-entry key layout.

## Arm 66 reachability follow-up

At base `2f595b75da`, the body verifier started at two direct calls.
The follow-up checks both lower-half switch paths independently against
the target, using [RE-010 arm names](../RE-010-node115-dispatch-switches/arms.tsv)
as a lead. The switch subtracts 0x86 and selects index 20 on borrow.
Index 66 therefore corresponds to the in-memory word 0xc8. The verifier
decodes the RIP-relative table address and signed i32 entry. Capstone 5.0.7
checks the straight-line arm up to the direct call inside each router FDE.

| Table and index | Arm start | Router call | Handler | Call to 0x2c69b70 |
| --- | --- | --- | --- | --- |
| 0x609f00[66] | 0x2bda949 | 0x2bda959 | 0x2c0b5a0 | 0x2c0b8dd |
| 0x60a360[66] | 0x2bdbc89 | 0x2bdbcac | 0x285e2d0 | 0x285e2fa |

Both handlers have a call site for this body. The central handler has
additional preconditions, so selection alone does not guarantee a charge.
The second run in [offline.log](offline.log) rejects independent one-bit
changes to both table references, both entries and both call destinations.
No additional windows or component gate credit.
