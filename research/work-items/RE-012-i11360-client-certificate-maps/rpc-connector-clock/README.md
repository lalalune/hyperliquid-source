# RE-012 #11360 | Which clock starts the peer connection timeout?

Transport and node runtime, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 222005b74705fb0168d685e548a49d5494a5edfb.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-handoff stopped at 0x5a64d01. Continue the
same interpreter through the clock wrapper at 0x5c842e0 twice, scripting
only successful clock_gettime(1) returns at the GLIBC slot. The first
pair survives at connector+0xa10/+0xa18. The call at 0x5a64d1d through
0x64e0f70 converts binary64 seconds at +0xf88 into RAX seconds and EDX
nanoseconds. After another 0x4e0 copy the call at 0x5a64d51 supplies
the **second** sample for checked addition. A valid sum goes to stack
+0x9c8/+0x9d0 with state 2 at +0x978 before 0x5a64e07. Context lookup
is scripted at 0x5cf2b50. Its low tag bit selects +0x240 or +0x160.
A billion at the selected offset plus 0x90 branches to 0x5a6561c.
Overflow instead reaches 0x5a64d93 with RSI zero before that lookup.
The wrapper rejects a billion nanoseconds at 0x5c84310.

Test results: [offline.log](offline.log) records 480/480 independent
Rust comparisons, 120 with selected timeouts and 360 synthetic overrides.
Using the first sample for addition breaks 188 rows. Overrides test
quarter seconds, rounding up to six seconds and the unsigned high bit.
Signed maximum, carry across maximum and a poisoned unselected context
test branch order. Only the normal 5/60 values are attributed to callers.

Runtime logs: [frames.log](frames.log) lists state flag, second sample
pair, context tag, sentinel flag, override or dash, saved first pair,
converted pair, then branch or context tag, state and deadline pair.
[native.txt](native.txt) gives ELF VA relocations, containing half-open
FDEs with hashes and visited instructions plus stops. Earlier setup
and memcpy substitutions follow rpc-peer-handoff.

## Reproduce

From repository root on Linux x86-64 with tools in offline.log

~~~sh
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-connector-clock
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

Standalone Rust model and mutant, no Cargo dependencies. Static x86_115
only. No captured execution, code equality, masks, registration or gate.
Fallback helper, clock failures, runtime internals and actual expiry stay
open. Next follow the deadline and peer payload into the first inner poll.
