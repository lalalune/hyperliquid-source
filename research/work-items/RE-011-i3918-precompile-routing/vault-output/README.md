# RE-011 #3918 • 0x0802 address routing and result

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 730c3980166e424ccecf670ff9a1e87b929cfff9. Component evm.
Independent MIT Rust in src/evm/src/address_reads.rs and fork_state.rs.
The dispatcher shares the tuple decoder and retains its raw provider API.
The new typed adapter accepts caller-supplied state operations.

## Evidence

Change types: non-ui
Proof of change: base lacks the adapter. The Rust tests cover 60 hit cases, 64 short lengths, 24 dirty padding positions at two gas levels, oversize input and two miss outcomes.
Test results: see offline.log for both profiles and the prior admission suite.
Runtime logs: before.log and offline.log. Only independent Rust executed.

From the root on Linux with the cached locked dependencies:

```sh
q=research/work-items/RE-011-i3918-precompile-routing/vault-output
bash "$q/replay.sh" >work/vault-output.log && diff -u "$q/offline.log" work/vault-output.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log add only src/evm/tests/vault_output.rs to base and run
`cargo test -q --offline --locked --manifest-path src/evm/Cargo.toml --test vault_output`.
The earlier tuple-admission, dispatcher-placement and vault-time packets
supply preflight, suffix identification and the date arithmetic respectively.

## Static trace

All addresses are ELF VAs. The .text offset is VA minus 4096.
The table slot 0x646e558 points to 0x38e06a0. The replay checks the
FDE and decodes 506 instructions across 2481 bytes. The selected raw
listing ends at 0x38e0e80. No masks. Four single-bit displacement
mutations each change the corresponding decoded destination.

After padding checks the concatenated payload at rsp+0x51 is copied
to rsp+0x10 at 0x38e09ab..0x38e09c5. Its last 20 bytes at +0x24
go to +0x140 for both the tree comparison and 0x4553090. A tree hit
selects node+8+i*0xb8. The other path rejects a flagged or out-of-range
index, wraps head+index once by capacity and selects data+i*0xd0+0x18.
Both hit paths join at 0x38e0ba5. The first 20 bytes go to +0x100
and +0xe0 for calls through slots 0x64e5070 and 0x64e6e90 respectively.
The first return survives in r14. The second supplies vault-time's
three dwords. Word names and the user/vault interpretation are inferred.

On miss 0x38e0ce5 copies the second address after tag 7 for 0x46de430.
The comparison at 0x38e0d44 forwards the two trailing words only for
0x8000000000000024. Other results exit before output gas. The special
case is a branch test, with reachability from the real formatter unknown.
The common encoder byte-swaps both words, zeroes the leading 24 bytes
of each, and accepts equality at 3112 + 33 times input length.

The tests use synthetic helper outputs. State lookup internals, the
nonempty context invariant at 0x38e0bb1, diagnostics, allocation and
unwinding remain outside the adapter. No native execution, Rust byte
match, new registry window or full gate requested. Next reconstruct
the physical lookup and check wraparound against the index helper.
