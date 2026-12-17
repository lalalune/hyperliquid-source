# RE-011 #3918 integer callback errors at the HyperEVM provider boundary

Component evm, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 64ccc401f0443dcc9fb93198c82cc79d96c8add7.
Final replay after rebasing onto 8633b278d96d7e1d817572054db8a57509173337.
Rust path src/evm/src/fork_state.rs, dispatch_read_precompile.

## Reproduce

Use the logged Linux toolchain and cached locked dependencies, from
the root of this packet revision.

```sh
q=research/work-items/RE-011-i3918-precompile-routing/integer-callback-errors
bash "$q/replay.sh" >work/errors.log && diff -u "$q/offline.log" work/errors.log
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

For before.log copy the packet to the reference revision, capture both
streams from the same script and retain the first 14 and last 12 lines.
The panic PID varies. The assertion stops the baseline after debug.

## Evidence

Change types: non-ui
Test results: 354840 dispatch checks, 118208 decoder comparisons and 43 EVM cargo tests per profile (debug and release).
Proof of change: 178424 message mismatches before, zero after. Provider call counts stayed at 58088 per profile with zero calls for invalid input or failed preflight.
Runtime logs: before.log and offline.log give input hashes, compiler, ELF VA records, raw branch and error instructions and offline Rust output. No captured code ran.

The dispatcher-placement replay checks the digest, FDEs and table
relocations. read-abi-integers/calls.py identifies twelve calls into
0x3896ec0, 0x3897020 and 0x3897200 with error descriptors for
(uint32), (address,uint64) and (uint64). See that packet for complete
decoder bytes and the distinction between error tags 0 and 1.

trace.py follows the non-12 branch from each call in its FDE. For
example 0801 takes 0x38e490a then 0x38e4a79. 0812 goes directly
from 0x38e6530 to 0x38e65d7. All reach 0x38f9750, allocate 13
bytes, store two overlapping immediates at offsets 5 and 0, write
length and capacity 13, and clear the first output qword. The
ordinary Error interpretation follows read-dispatch-outcomes.
The trace assumes normal helper returns and successful allocation.
It records branch sites and construction through ret, omitting
intervening decoder payload moves. Code file offsets equal VA-4096.

## Implementation and comparison

Keep the public decoder's typed diagnostics. Collapse failures only
at the provider dispatcher. check.rs uses the extracted descriptor
and reconstructed bytes for each key. It varies every byte through
one trailing byte over 0..255, all shorter lengths, tuple length,
2000 and 2001 at preflight minus one, equality and maximum gas.
A counting provider returns a sentinel to isolate the callback
boundary. The prior decoder oracle checks typed payloads separately.

## Results and limitations

This covers malformed integer input for 12 of 21 keys. Provider
success semantics, allocation failure, native ownership and remaining
decoders are outside this comparison. No compiled body, mask,
registration or milestone claimed. Next trace the two-word
decoder and malformed input handling for 0800.
