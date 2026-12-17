# RE-010 · #3912 · Multisig typed recovery

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `9c8ff71a69095a85c123c2017ac353b02d62416a`. All addresses are ELF
virtual addresses. This packet reconstructs the 20 functions between
the [fixed](../RE-010-i3912-payload-fixed-checks/README.md) and
[owned](../RE-010-i3912-payload-owned-checks/README.md) multisig payload
receivers and their individual EIP-712 digest wrappers.

## Observations

[check.py](check.py) checks the parent GOT slots, receiver bodies and direct
calls against the artifact. It joins 20 distinct receiver calls to 20
584-byte functions and 20 digest wrappers. Each measured extent has a
corresponding unwind record and a complete Rust function symbol.
For example, the function at `0x46e61a0` calls `0x4431d20` at offset
`+0x1c`. On success it forwards all 32 bytes following the result tag
with the original signature and output pointers through GOT slot
`0x64e0ad8` to `0x1536a90`. The curve result passes straight through.

On a digest error, the function reads a 24-byte value at result offset 8.
The first word selects one of six arms via `0x7d84ec` in this example.
Five arms copy fixed messages from `0x47b812` through `0x47b8d3`.
The sixth passes the original string through the Debug adapter at
`0x16a22a0` using the template at `0x443e54`. The function drops the
original error at `0x46ee560` before passing a fresh message to
`0x4303490`. The output has tag 1 and the returned handle at offset 8.

## Interpretation and controls

[wallet.rs](wallet.rs) models this as an Eip712 trait call, conversion of
the first error to an Eip712Error::Message with its Display text, then
conversion into anyhow. The additional rendering of a Message therefore
quotes and escapes the original payload. The Rust names and const-generic
payload are modeling choices. [curve.rs](curve.rs) supplies synthetic
digest and curve replies. Its payload marker also binds each emitted
digest call to a distinct Action index. No synthetic helper is counted.

Taking the destructor address keeps the pointer calling convention on
this compiler. With that declaration compiled out, ThinLTO passes the
error drop information in two registers. All 260 synthetic results still
agree, but each of those 20 bodies is 602 bytes. The rejected object hash
and common unrelocated body are preserved in `records.json`.

[cases.py](cases.py) interprets the #115 bytes offline. The 13 returns per
function cover zero, all-one and patterned digests, a curve error, all
five fixed errors, two empty-string capacities, escaped Unicode and a
257-byte message. The interpreter follows the original error destructor
and checks release arguments. It models reserve, copy, formatting,
deallocation, anyhow and both cryptographic boundaries. Five additional
injected paths per function check cleanup after reserve or formatting
failures, exception resumption and a second exception during cleanup.
The landing pads come from the checked exception tables.

## Evidence

Change types: non-ui

Test results: Linux x86-64 on the base above with this packet, rustc
1.95.0, LLVM 22.1.2 and the locked SV1 dependencies. The two independent
builds yielded identical recovery objects. Of 11,680 bytes, 9,845 agree
raw and all 9,760 outside the 480 four-byte PC32, PLT32 and GOTPCREL
fields agree. Placing only those fields gives 11,680 identical bytes.
The verifier also checks 120 jump entries, 960 exception-table bytes,
ten data objects, vtable slots, import bindings, and every mutation and
truncation listed in the log.

Runtime logs: [offline output](validation.txt), [raw object bodies](rebuilt.hex)
and [target bytes, bindings and controls](records.json). From the root run

```sh
d=research/work-items/RE-010-i3912-payload-recovery
bash research/work-items/RE-010-i3912-payload-owned-checks/dependencies.sh
uv run --offline --with pyelftools==0.33 python -B "$d/check.py" > work/recovery-115.log
cmp work/recovery-115.log "$d/validation.txt"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

No captured executable ran. Synthetic errors demonstrate how these
functions handle replies. Their reachability from ordinary signed inputs
is open. The byte counts exclude data, dependencies, exception tables,
digest and curve callees. The next step is to close the individual
wrapper calls against the paired digest layouts. Component identity,
helper closure and whole-node equivalence remain open.
