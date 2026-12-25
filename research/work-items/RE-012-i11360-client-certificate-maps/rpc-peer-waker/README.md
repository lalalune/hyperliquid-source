# RE-012 #11360 | Which waker survives a peer refresh registration?

Transport and runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base cd02edb0c5c12fec352006e3871865e18e697813.

## Evidence

Change types: non-ui

Proof of change: rpc-peer-wheel stopped at 0x5cf2e4b. Continue all 36
diagnostic fixtures to the indirect call at 0x5cf2e94. Assert RELATIVE
slot 0x64e0518 resolves to 0x5ce91b0, RDI = timer+64 and RSI is the
context's first pointer. Run through return at 0x5cf2e9a.

Test results: [offline.log](offline.log) and [runtime logs](frames.log).
47/47 Rust comparisons. Columns are fixture, error, initial state,
old present, injected wake, final state, retained data (zero if absent),
ordered callback slot.data. Slot roles inferred from usage. State zero
acquires +16, clones via slot 0 and replaces the pair before releasing,
then drops old data via slot 3. Changing 1 to 3 during clone instead
clears the pointer and dispatches slot 1 on old then new. Initial 2
dispatches slot 2 on incoming data only. States 1, 3 and corrupt 255
leave storage alone, including an existing pair.

## Reproduce

From Linux x86-64 repository root with rustc, Python and Capstone versions
in [offline.log](offline.log), run

~~~sh
set -eo pipefail
q=research/work-items/RE-012-i11360-client-certificate-maps/rpc-peer-waker
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/check.sh" | diff -u "$q/offline.log" -
~~~

[Native records](native.txt) give ELF VA half-open FDE ranges and hashes
followed by selected instructions with bytes. Synthetic offline memory only.
Standalone Rust compiled once, no dependencies, byte masks, linked-code
comparison, registration request or gate. No captured execution.

Inherit wheel setup. Callback bodies are synthetic with explicit clone
result (TABLE,42) and input data 41, old 17. No actual race, unwind
or task dispatch proof. Next trace poll status through the peer caller.
