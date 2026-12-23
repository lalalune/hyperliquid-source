# RE-002 vendored-crates part 14: second RPC factory table (0x64504b8), clone and shared

Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Issue #11389.

## Observations

- Table 0x64504b8 (RELA): drop 0x2dfcf00, size 0x30, align 8, then 0x2cfe8a0, 0x2cfe450, 0x2cfe530. It has the same
  method layout as the factory table 0x6450488 that RE-011-i3922-router-captures rebuilds (copy 0x2cfe810, build
  0x2cfe4c0, shared 0x2cfe6a0), with the callback at +0 instead of +32 (RE-011-i3922-box-factories already noted this).
- 0x2cfe8a0 (181 B) reads a byte at +0x28, clones four Arc fields at +0x10, +0x18, +0x20, +0x8 (in that order),
  copies the callback word at +0, boxes 0x30 bytes and returns the table in RDX. Its cleanup calls the table drop
  0x2dfcf00, which drops +0x10..+0x28 through 0x2ded680 and then the Arc at +8.
- 0x2cfe530 (362 B) consumes the box: calls the callback, frees the 0x30 box, clones the built service into a
  Pending value; its cleanups call Request drop 0x2dffa20 and Box<dyn Service> drop 0x2ddbe20, the same helpers as
  the router-captures shared 0x2cfe6a0.

## Result (offline.log)

The router-captures Factory/Make model (harness/src/main.rs, derived from RE-011-i3922-router-captures/wrapper.rs)
with the capture changed to `(Inner { on: bool, a: Arc, b: Arc, c: Arc }, Arc)` compiles, with rustc 1.95.0,
opt-level 3, thin LTO, 16 codegen units, overflow checks and -inline-cold-callsite-threshold=60, to:

| #115 | bytes | raw-equal | outside relocations |
|---|---:|---:|---|
| 0x2cfe530 shared | 362 | 313 | equal |
| 0x2cfe8a0 copy | 181 | 158 | equal |

2 functions, 543 bytes, 471 raw-equal. packet.py checks every relocation field against what #115 refers to
(GOT slots for _rjem_malloc, _rjem_sdallocx, memcpy, handle_alloc_error, panic_in_cleanup; table 0x64504b8).
Direct callees compiled at other sizes than #115 (the Request drop, 61 vs 66, and the table drop, 83 vs 85) are
modelled helpers; they are recorded in records.json and the labels, not claimed.

Control (plan.json control_edit): with the bool declared last, copy is 182 B and does not match; shared still
compiles to 362 B and matches, so only the copy constrains the field order.
Build 0x2cfe450 (111 B) also comes out at its #115 size; it is already registered by RE-011-i3922-box-factories and
is not registered again here.

## Inferences and unknowns

- Inference: derived Clone reads `on` first, so the capture struct declares the bool first; the separate Arc after it
  drops last (drop order of 0x2dfcf00).
- Unknown: the concrete Arc payload types, the producer that installs this box, and the component that owns it. The
  windows follow the neighbouring router-captures attribution (evm-rpc, dependency vendored-crates).
- Build note: rustc 1.95 `-O` (the router-captures recipe) is opt-level 3, so the harness sets opt-level = 3.

## Reproduce

    python3 research/work-items/RE-002-node115-part-vendored-crates-14-factory-capture/packet.py
    python3 research/work-items/RE-002-node115-part-vendored-crates-14-factory-capture/packet.py --rebuild DIR [--plain]
