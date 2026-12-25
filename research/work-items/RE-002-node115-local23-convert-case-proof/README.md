# RE-002 #3929 · convert_case and the two CreateInputs address consumers

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `50c407a783c398ab551bad9d46a5da42fc49af59`. Scope is this
vendored-crates evidence packet. Static analysis only.

## Build attribution

The independent node115-l1-block-number-precompile manifest and lock select
alloy-primitives 1.7.3 and derive_more 2.1.1. Both display and from_str
enable convert_case 0.10.0 in the derive_more-impl procedural macro.
Its utils.rs calls Casing::to_case on an identifier. The library delegates
to StateConverter. The Display expansion has a rename path for empty fields,
and FromStr uses a forwarding expansion for a single-field struct.

Address uses wrap_fixed_bytes with an empty extra derive list. It implements
Display separately and forwards Debug to the inner FixedBytes, which asks
for lowercase prefixed hex. Thus the independent host dependency explains
neither runtime case conversion nor the spelling of the field labels below.
Neither 0.10.0 nor 0.11.0 is established for the target. A target build
record or distinctive expansion evidence is missing. No absence claim
about other call paths follows.

## New caller evidence

Previous work in RE-001-node115-alloy20-debug and
RE-002-i3929-p01-alloy-primitives-bloom-hex identified the shared formatter,
two method slots and four OnceCell calls. The new result binds both sets
to named fields by following the enclosing Debug argument construction.

At ELF VAs 0x2c7c090 and 0x3c4c820 two 580-byte FDEs load a record via
two pointer reads and write CreateInputs. Each uses its own label pool and
vtable set. The verifier tracks register values and stack pairs through
the eight calls per copy. RSI/EDX select the field string, RCX points to
the pair and R8 selects the common adapter table. On the ordinary successful
path through 0x167d950, adapter 0x1687260 dispatches via pair metadata +24.

| Field | Record offset | Observation |
| --- | ---: | --- |
| caller | 0x78 | size 20, alignment 1, method 0x1450870 |
| scheme | 0 | size 40 |
| value | 0x48 | size 32 |
| init_code | 0x28 | method 0x1450260, distinct RELATIVE drop targets 0x2c9aa90 and 0x3d0d260 |
| gas_limit | 0x68 | shares the next field's table within each copy |
| reservoir | 0x70 | size 8 |
| cached_address | 0x8c | size 21, alignment 1, methods 0x2a027f0 and 0x43c6410 |
| cached_init_code_hash | 0xa1 | extra stack reference, size 8 describes the reference |

The two OnceCell methods compare the first byte to one and advance the
receiver by one on the initialized path. Both ordinary and alternate calls
use GOT 0x64dfba8. Its RELATIVE addend equals the direct caller field method.
Thus the payload at +0x8d and the value at +0x78 share the same formatter.
It sets EDX to one and tail jumps to 0x144fb50, which stores the prefix
and references the lowercase alphabet. The fields support an Address
interpretation. The nominal receiver type remains ambiguous with equivalent
20-byte wrappers. Offsets apply only to these observed consumers.

## Offline proof

Python 3.12.14, Capstone 5.0.7 Intel syntax, pyelftools 0.33. From the root run

```sh
p=research/work-items/RE-002-node115-local23-convert-case-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The log records source hashes, eight raw FDE body hashes, call VAs,
label VAs, field offsets, tables, sizes/alignments and destinations.
The verifier reads the indexed FDE coordinates directly from .eh_frame,
assuming the common CIE's signed PC-relative encoding. No masks or catalogue
comparisons. Two in-memory controls redirect just the caller LEA displacement
to the corresponding cached_address table. Both retain the label and offset
and fail the expected layout and shared-method checks. Replay passed.
No target execution, compiler reproduction, new byte credit or gate change.
