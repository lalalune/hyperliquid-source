# RE-004 #3908 — five significant digits at 0x269d520

Assets, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision b2e0fbe83da214435193396931804cbf71e77480.
The assets mapped inventory includes this quantity leaf. The prior
[RE-001 packet](../RE-001-node115-five-significant-digits/) established
the scalar rule and CFG. Can independent Rust also reproduce the entire encoding?

## Evidence

One complete FDE at ELF VA `[0x269d520,0x269d69d)`, file offset 0x269c520.
One complete rustc STT_FUNC, 381/381 bytes raw equal, no masks, no unmatched
bytes. Exactly one occurrence of this encoding in .text. `bodies.bin` is
the compiler output extracted from the object. `census.json` records both
hashes, inputs, direct references, frame bytes and closed-form checks.
The static decoder rechecks all 79 instructions, including both division
widths and the multiply overflow return. Both direct calls, 0x2dd3ea1 in
0x2dd34f0 and 0x2dd4e64 in 0x2dd4530, pass r15 via rdi and consume rax
into r15. No outgoing calls, data references, vtables or code relocations.

The object CIE matches the zR CIE at 0xca6ed8. The sole object relocation
is R_X86_64_PC32 at .eh_frame+32 to the function section. The FDE at
0xd3f984 and object FDE describe the same span with no CFA changes or LSDA.
Raw unwind equality remains open. The object entry is 24 bytes with eight
trailing NOP bytes versus 20 and four in the target, and placement differs.

## Implementation and comparison

`floor.rs` tracks a decimal scale and progressively divides the input.
At scale 10^14 the only remaining threshold is 10^19. The quotient times
scale never exceeds the input, including u64::MAX. A simple unbounded
decimal loop compiled to 387 bytes. Separating the first and final
thresholds and retaining the negated continuation test gives 381 bytes.
Changing that test to `digits < 100_000` gave 374 in this build.
This is a source hypothesis. Names, economic units, indirect callers,
complete caller identity and the integrated build remain unknown.

## Reproduce

From the checkout root, Linux x86-64, Python 3 with pyelftools 0.33 and
rustc 1.95.0 (LLVM 22.1.2). No dependencies beyond core for the standalone
Rust library. Static only. Both objects go under ignored work/.

```sh
mkdir -p work
q=research/work-items/RE-004-node115-five-digit-floor
python3 -B "$q/census.py"
python3 -m unittest -v tests/test_node115_five_significant_digits.py
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The checker runs `rustc +1.95.0 --edition 2021 -O --crate-type lib --emit obj -C overflow-checks=yes "$q/floor.rs" -o "$obj"` twice and requires
identical code and frame sections. It reuses the RE-001 decoder and checks
62 distinct boundary points across 37 cells, including zero, powers of ten,
the division width transition and u64::MAX. It rejects a shortened body,
a changed first threshold and a corrupted final return. See `offline.log`.
Regeneration uses `python3 -B "$q/census.py" --generate`, then
`python3 -B "$q/register.py"` and `make catalogue`. The packet wrapper
uses register_census_delta and runs shard_registry on the assets shard
alone to preserve unrelated inline records.

No gate change. Next investigate the TWAP callers' relative-price lookups
at 0x2891f50 and 0x2892150.
