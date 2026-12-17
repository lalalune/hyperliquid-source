# RE-012 #3927 · Peer queue append and reserve linkage

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 5c03735e278e53d954361ab5686127631f058399. The node-runtime peer
response uses this shared rust-alloc routine. Keep foundation attribution.

## Evidence

Change types: non-ui

Proof of change: The [queue consumer](../README.md) passes a four-byte
key range at image VA 0x2cc6a35 (488d1486 4c89ef e81ff97bff) to
[0x2486360,0x2486782). The complete compiler section and FDE are 1058
bytes. Entry subtracts the iterator pointers, shifts by two, adds length
at +24, branches on carry to 0x248645b, and tests capacity at +0.
Growth at 0x2486491 calls 0x231e050 with alignment 1 and stride 4.
The same two builds reproduce the 142-byte reserve body after binding
handle_error and finish_grow at the prior sort-reverse-link placements.

Test results: Both saved ThinLTO compiler outputs agree on the section
and relocation list. [Raw comparison](offline.log) gives 1002 equal bytes
before placement, 1022 in sysroot-imports-link record 295 and 1058 after
placing all 14 real rel32 fields with S−4−P. No masks. Nine previously
open fields comprise the reserve call, two capacity diagnostic references,
three enumeration locations and three addition overflow GOT calls.
Shifted addresses, duplicate location and opcode mutation all fail equality.

Runtime logs: [offline.log](offline.log) contains compiler relocations,
source and target bytes, dynamic bindings, FDEs and controls. Static only.

## Reproduce

Run from the root with Python 3.12.3, binutils 2.42, rustc 1.95.0
(59807616e), two fresh output directories and the locked rsc_c_sort1 crates
cached. The initial offline build lacked cc 1.13.0. I populated the cache
with the first command. The existing harness uses release opt-level 3,
overflow checks and thin LTO. Its Rust sysroot retains MIT/Apache-2.0 terms.

```sh
h=research/work-items/RE-002-node115-sysroot-residual-census/harnesses/rsc_c_sort1
cargo fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "$h/Cargo.toml"
p=research/work-items/RE-012-node115-peer-response-queue/append-link
CARGO_BUILD_JOBS=4 bash "$p/build.sh" work/qa work/qb
python3 "$p/check.py" work/qa work/qb | diff - "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-peer-queue/Cargo.toml
```

## Placement assumptions and limits

The linker inputs are declared VAs. The separate 0x248b67f sequence
references the same capacity string and VecDeque location. Rebuilt objects
supply both full file paths, line/column records and literal. Dynamic
relocations identify their file pointers, imports and panic slots. The
checker compares three linked helper witnesses from the registry.
Enumeration uses the observed copy at 0x6432860. Multiple identical
locations exist, so this is a placement-conditioned comparison. It does
not independently predict linker ordering. Cloned and copied iterator
specializations can coincide. Private type spelling, transitive allocator
behavior, exception tables, the filter producer and whole ELF remain open.

Controller proposal: replace source of node115-rsc-2486360 with linked.hex,
encoding hex, offset 0, length 1058, SHA-256
`fce584de3465f76fce8bb38059ae5c842d9815f08d22b15017496609c735532a`,
relocations null, evidence offline.log. One raw-equal dependency window,
zero additional intervals, no gate. Next check the tree iterator used
before the selected-key append.
