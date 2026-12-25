# RE-012 #11360 | Peer timer tick conversion after resume

Linux x86-64 node #115, transport and runtime
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c3f7cc8083a40b8a5f9f79d8e571d61d7eaac7bb.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-suspend ended at the second poll entry.
With one budget unit, 0x5cf2d30 passes the tag 2 test, increments
the context count and calls 0x5cf1d70 on the uninitialized entry.
It installs the selected context and all-ones status. The call
at 0x5cf2e46 supplies the original seconds and nanoseconds.

0x5cead40 selects context+0x160 or +0x240. Relative to this selected
base, +0x88/+0x90 provide the time origin. The target adds 999999 ns
with carry before 0x5c84210 subtracts the origin. The multiply and
shift at 0x5ceadf3 divide the fractional part by one million.
The sign result clears negative offsets. Both a nonzero high word
and a low word at least 2^64-3 select that upper bound.
At the tail jump to 0x5cea7c0 the replay compares all four arguments
against base+80, base, clamped ceiling milliseconds and timer+32.

Test results and runtime logs: [offline](offline.log), [36/36
resumed deadlines with synthetic zero origin and 15 controls](frames.log),
[half-open FDE hashes and visited ELF VA instructions](native.txt).
Controls cover zero, millisecond and carry neighbors, a later origin,
one nanosecond across a second, three saturation neighbors, signed
carry overflow (0x5ceae5c) and invalid origin (0x5ceae43).

## Reproduce

Linux, repository root, Python 3.12.3 and Capstone 5.0.7.

~~~sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-ticks
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

## Limits

Inherits suspension assumptions. Model FS loads at 0x5cf2d4b,
0x5cf2d57 and 0x5cf2d85, check the budget store value at
0x5cf2da1 without writing TLS, and model the single-thread effect
of lock xadd at 0x5cf2dde. No captured execution, concurrency,
compiled comparison, masks, registration proposal or gate.
Next trace 0x5cea7c0 for already elapsed versus future ticks.
Queue insertion, wake time and peer reuse remain unresolved.
