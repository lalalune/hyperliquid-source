# RE-010 signed conversion for exchange deployment

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The exchange closure inventory includes the complete asset conversion at
`0x434f910..0x434fad5`. This packet tests the last unmatched reader in the
three-entry decimal family. Files in scope are the independent Rust probe
and comparison here, the asset entry in `research/byte-windows.json`, its
two census expectations and generated catalogue outputs. The existing
`src/exchange/src/token_scaling.rs` API keeps the caller-visible buffer.

## Evidence

- Change types: non-ui
- Test results: two rustc 1.95.0 builds, 2,747 decoded comparisons with zero
  return differences and 18 rejected corruptions. See [validation.txt](validation.txt).
- Proof of change: [bindings.json](bindings.json) contains target bytes,
  source and target digests, operand bindings and the earlier 452-byte
  negative result. [rebuilt.hex](rebuilt.hex) is the raw 453-byte Rust FUNC.
- Runtime logs: [offline checks](validation.txt) and
  [differential stream hashes](differential.json). No captured code was run.

## Observations

The relative relocation at `0x64e7ec0` resolves to the FDE start. The
exponent is the low byte of RSI. RDX addresses four little-endian words.
The power ladder rejects magnitudes above 19. Negative exponents use a
distinct product buffer and test its overflow byte. The nonnegative path
checks for a zero divisor, calls through `0x64dfb80` and reloads the quotient
from the input pointer. At `0x434fa94` the code compares all four words
against `0x0ccc_cccc_cccc_cccc` exclusively. It then ORs the three high
limbs, branching to the successful return at `0x434face` on zero. The
successful low word is returned in RDX. Only the option tag is compared on
refusal.

The [previous experiment](../RE-010-node115-exchange-transitions/wide.rs)
used a generic checked narrowing. The [new probe](wide.rs) spells out the
high-limb test and uses a cold hint on the successful branch to reproduce
block placement. This is a layout hypothesis. The original source,
frequency of success, meaning of RDI and original dependency version are
unknown. The probe takes the wide operand by value to test the calling
convention. Its safe Rust return test excludes mutations of the moved
value. The [exchange API comparison](../RE-010-node115-exchange-transitions/scaling.json)
checks the four caller-visible words separately.

The match is 447/453 raw and 445/445 outside two four-byte operands with
addend -4. At offset `0xe3` PLT32 selects the local product body, with
linked destination `0x43be790`. At `0x171` GOTPCREL selects
`div_rem_by_ref`, with linked slot resolving to `0x144dde0`. Both source
referents are checked against their object sections. Their extents differ
from the target, 360 vs 1,127 and 5,809 vs 5,874 respectively. Neither
helper receives credit. There is no whole-ELF, linker or module identity
claim. Count the caller once under assets.

## Reproduction

From the repository root with the offline registry cache available, run
`python3 -B research/work-items/RE-010-node115-exchange-wide/verify.py`.
The script builds only the licensed ruint 1.21.1 dependency and its
prerequisites from the pinned w3cs dependency graph. It uses the existing
decoder for all signed byte exponents, values at word boundaries, seeded
256-bit inputs, the acceptance cutoff and product overflow boundaries.
The decoder follows both arithmetic helpers with memory operations modeled
by the existing harness. Raw inputs and answer streams are under
`work/exchange115/wide-cargo`. Check the packet with
`sha256sum -c MANIFEST.sha256` from its directory.
