# RE-001 #3906 · SetReferenceOracleConfig JSON object arm

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference cd48e6e269. Does the object arm share the value
decoder, map builder and cleanup of the string-key sequence?

## Observed ELF virtual addresses

[keyed.py](keyed.py) checks the parent calls at 0x1e11dec and
0x1e1256d in 0x1e11970 and the RELATIVE-backed variant label loaded
at 0x1e126d2. Dispatcher 0x2d8eb70 calls the sequence reader at
0x2d8ec61 and the object visitor **[0x27c7dd0, 0x27c80b1)** at
0x2d8eda5. The latter calls key reader 0x1db99f0 at 0x27c7e8b and
value reader 0x1dbe040 at 0x27c7ebe. Their panic locations at
0x6433610 and 0x64229e8 resolve to the same read.rs 570:9.
The value path at 0x1dbe0d1 and the [sequence](../RE-001-node115-oracle-changes-27d74b0/)
tuple path at 0x1de03a2 both reach 0x1ecafc0. Its derive descriptor
names UnvalidatedReferenceOracleConfigChange with five elements.

The NEG at 0x27c7e98 overflows only for 0x8000000000000000.
JO reaches the builder path at 0x27c7f30. The next comparison
against 0x8000000000000001 reaches the key error path at 0x27c7f7c
on equality. Value tag 2 at 0x27c7ec8 goes to 0x27c7f83, where
the already-read key needs cleanup. The loop at 0x27c7fd0 advances
72 bytes per pair. It skips key deallocation on zero (JE at
0x27c7fe0) and optional buffer deallocation on a signed nonpositive
word (JLE at 0x27c7ff2). The duplicate-key arm uses the 13 bytes at
0x5f7454 and custom error 0x2e322d0.

## Implementation and comparison

[src/lib.rs](src/lib.rs) uses wave 5 SmallMap with String and the
RE-008 change model. The untagged enum is a way to instantiate a
second decoder context. It makes no claim about vote tagging.
With seven codegen units this probe yielded 766 bytes and byte
tests in place of NEG/JO. Eight units give one relocation-qualified
visitor, zero raw-equal functions, **671/737 raw, 669/669 outside
17 four-byte fields**. Only PC32, PLT32 and GOTPCREL object fields
with addend -4 are masked. [census.json](census.json) contains
offsets, destinations, raw differences, FDE, CFI, 28 matching LSDA
bytes and hashes. [bodies.bin](bodies.bin) holds the object body.
Both one-byte shifts and nine bit flips including both discriminants,
stride and cleanup branches fail. Each field redirection passes
the mask and fails the destination check.

[offline.log](offline.log) shows the separate comparisons from two
clean builds. Key and value seeds agree outside fields (233/233 and
167/167), as do has_next_key, growth, custom error and the row and
vector drops. The same build also reproduces the sequence visitor
0x27d74b0 and both reference the same compiled builder symbol.
Only the object arm is registered here.

## Remaining gaps

Builder 0x2da2310 remains 420 vs 432 bytes, change decoder 0x1ecafc0
3275 vs 3348, peek_error 0x1d75420 207 vs 102 and parse_str through
0x64e08f8 → 0x5c56b60 1484 vs 619 (source vs target).
Types and compiler partition remain inferred. Other transitive calls,
data, vtables, allocator bodies, CIE and final placement remain open.
Next isolate the 12-byte builder extent difference. No gate or
denominator change.

## Reproduce

From the repository root with locked dependencies cached on Linux
x86-64. [check.sh](check.sh) uses rustc 1.95.0, ThinLTO, overflow
checks and saved objects. Passing a directory containing builds 1
and 2 replays them. Neither target nor probe is executed.

```sh
p=research/work-items/RE-001-node115-oracle-map-27c7dd0
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/check.sh" >work/keyed-replay.log
cmp work/keyed-replay.log "$p/offline.log"
```
