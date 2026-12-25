# RE-001 #3906 · Foundation · ordinary identity result in node #115

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `00efe93c37332eb1bddaae5e4ee298a6e3a2415a`. Worker new24-foundation-257.
Question — which gas and status fields survive the ordinary 0x04 callback
and conversion on both sides of the gas check?

The sole Rust unit `src/revm-precompile/src/lib.rs` uses std only. Its
registry and identity_run previously exposed membership and a Result
containing cost and bytes on success. The new run_identity_frame method
checks membership, shares the callback logic with identity_run and returns
status, bytes, gas remaining and reservoir even on failure. None means
outside this method's scope. One unit test adds registry misses and 32/33
byte checks. Divisor, MSM, error formatting and fork tables are unchanged.
The hl-node re-export does not establish use by a running node.

## Observations

All coordinates are ELF VAs. offline.log contains five complete unwind
range hashes, selected disassembly and RELA resolutions. verify.py decodes
the actual .eh_frame, checks complete linear instruction decoding and
internal immediate jump destinations. This does not resolve indirect jumps.

* The registered evm selector 0x46a0eb0 already matches 241/241 bytes.
  Address 04 misses its seven comparisons. On the ordinary path after
  enumeration, 0x2a6ac55 calls 0x2a6c360. For zero prefix and big-endian
  suffix 4 the fast lookup uses 56-byte stride and tests an absent marker.
  The fourth static descriptor at 0x64c0570 has key 04 at +32 and
  R_X86_64_RELATIVE at +24 to foundation identity 0x5c3b440 (237/237).
  See RE-002-node115-revm-precompiles-link for the descriptor run and
  RE-021-scaled-precompile-route-115 for the alternate path.
* Assuming this entry is installed and the direct slice branch at
  0x2a6ac79 falls through, 0x2a6ad99 loads limit and reservoir from
  r14+0x80/+0x88 into rcx/r8, calls [rax+24] with result at rsp+0x40.
  The callback compares 15 + 3*((len+31)>>5) unsigned against rcx.
  Above limit it returns tag 0x8000000000000001 with zero length and cost.
  Empty and copied successes add 35 to that tag and store cost at +0x38.
  The copy path saves r8 in rbp around malloc (registered 0x6355830)
  and imported memcpy. Allocation failure branches to 0x141e264.
  All three returning paths write r8 to +0x50, consistent with the earlier
  RE-002-node115-revm-output-layout result.
* The caller compares with rbp=0x7fffffffffffffff plus 39, which neither
  tag equals. It saves rsp+0x90 at rsp+0x150. Success takes the unsigned
  >= rbp+37 edge and failure the equality with rbp+2. Both bypass message
  formatting and restore the reservoir at 0x2a6b62e. The call at 0x2a6b697
  passes the rebuilt record and original limit via slot 0x64e7150.
* At 0x5be6a80 the unsigned tag selection gives rcx=0 for success and
  2 for failure. PSHUFD 0x4e swaps the two qwords from +0x48, placing
  reservoir first for both output stores at +0x40. Failure stores zero
  remaining and selects 0x23 instead of generic 0x31. Success subtracts
  cost, takes JAE at 0x5be6bd3 and selects 2. Remaining and status land at
  +0x38 and +0x58. Field names and Return/OutOfGas are inferred.
* Independently re-compared registered revm-handler 20.0.3 ThinLTO
  linked-code.bin at offset 409156 against this converter. Both hashes
  checked. 729/732 raw, differences 67..69 inclusive in the PC32 field
  at +67 to 0x64bfa00. No masking or placement claim. The new Rust
  method spans portions of several target functions. Its 417-byte object
  and five actual helper relocations are logged separately. BTreeMap
  comparison and Vec allocation differ from target storage and Bytes.
  No new registerable interval, caller identity, runtime activation,
  allocation failure equivalence, ABI equivalence or gate credit.

## Offline replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0 on Linux
x86-64. Static analysis only. The verifier compiles the actual crate
with edition 2024, -O, overflow checks and one codegen unit. Only the
independent Rust driver and library execute. Expected vectors use decoded
price, tag and status operands with manually reconstructed branch semantics.
12 lengths times five limits times three reservoirs across seven registry
constructors give 1,260 checks, including equality and one below cost.
Three independently corrupted instruction buffers alter the r8 load,
reservoir store and shuffle. Each must fail its operand check.

```sh
make doctor
make verify
P=research/work-items/RE-001-node115-new24-foundation-257-proof
cargo +1.95.0 test --offline --locked -j2 --manifest-path src/revm-precompile/Cargo.toml --target-dir work/257/target
python3 "$P/verify.py" >work/257-replay.log && cmp "$P/offline.log" work/257-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
```
