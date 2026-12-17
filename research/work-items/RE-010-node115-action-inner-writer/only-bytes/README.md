# RE-010 / #3912 · Can the inner signer serialize an action as a byte?

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `cb18f4c34278aebd742da4496d08923dd4b5abde`.

## Reachability

The named [inner writer](../README.md) always dispatches a successful
third element to 0x36b1600. The branch at 0x41d4930 cannot select the
byte probe in this writer with valid, nonaliasing input. Its condition
is independent of both address values and the child tag.

* Writer 0x41d4870 first writes array length three. At 0x41d48cf it
  stores 0x8000000000000000 in the first tuple word at RSP, using the
  constant loaded into RBP at 0x41d4887. The serializer pointer and
  element count are at +24 and +32.
* Both [address functions](../../RE-010-node115-action-address-elements/README.md)
  receive that same RSP as their second argument. At offsets +0x1e
  through +0x2d they load and negate the word. Only the signed minimum
  overflows. This skips the buffer flush at +0x32 and jumps to +0xd4.
  The remaining path formats a 20-byte address and writes its 42-byte
  string via the serializer at +24. It writes the result at the caller's
  RSP+48, leaving the tuple word unchanged.
* Errors return before the child. After two successes, 0x41d4929
  reloads the unchanged word. The comparison against RBP falls through
  to the ordinary call at 0x41d4942. Thus the existing
  `MultiSigPayload::encode_l1` array prefix and two string writes apply
  even when the action would hit a special case in the separate probe.

## The dormant path

The exact FDE [0x36b1570, 0x36b15ff) forms index 20 for a raw unsigned
word below 134 and otherwise subtracts 134. It calls 0x3b5a620 when
the low 32 bits of (index − 28) are at least 64 and the full index is
at least 27. Among raw words 0 through 225, only 161 meets both
conditions. At that call RDI points eight bytes past the tag. RSI
points to the four pointer and length pairs below.

| Virtual address | Length | Bytes |
| --- | ---: | --- |
| 0x79d5a6 | 6 | Action |
| 0x79d6bf | 10 | SpotDeploy |
| 0x45a144 | 4 | type |
| 0x79c82d | 10 | spotDeploy |

The entire callee [0x3b5a620, 0x3b5a623) returns AL = 1, as do both
early exits of the probe. At 0x41d49ad that low bit selects array
length, buffered unsigned integers, release and regular action writing.
The byte append at 0x41d4a4e requires a clear bit. This is consistent
with rmp-serde's OnlyBytes rejection. The names and Rust types are
inferences. Six high-word controls include 32-bit aliases to distinguish
the two comparisons. Raw words alone establish neither valid native
objects nor parser acceptance.

## Evidence

Change types: non-ui

Proof of change: [probe.py](probe.py) uses the existing offline x86 model
with the scalar address formatter. It checks exact FDE extents, all 226
low words, six high words, descriptor addresses and contents, the child
pointer and returned byte. In-memory mutations to the tag subtraction,
first descriptor displacement and callee return each fail the intended
check. Only the independent Rust program executes natively.

Test results: [tuples.tsv](tuples.tsv) records lengths and SHA-256 after
byte-for-byte comparisons. Inputs are all 192 [spot fixtures](../../RE-005-node115-spot-deploy/actions.tsv)
and 18 distinct named noop, twapCancel and updateIsolatedMargin outputs
checked against [direct writer hashes](../../RE-010-node115-rmp-signable/cases.tsv).

| Mode | First two elements | Cases | Observed prefix before child |
| --- | --- | ---: | --- |
| 0 | Two addresses | 210 | 0x93 and two 44-byte encoded strings |
| 1 | Synthetic bytes 127, 128 | 210 | 93 7f cc 80 |
| 2 | Synthetic bytes 255, 0 | 210 | 93 cc ff 00 |

The model checks the actual prefix at each address call and at the
child decision. **Only modes 1 and 2** then replace the emitted prefix
with an empty sink and inject a two-byte buffer at 0x41d4929. They
test behavior outside normal signing. All 420 controls release the
buffer once before dispatch. With a synthetic error at each of three
flush calls, spotDeploy and twapCancel each retain respectively zero,
one and two bytes, propagate the wrapped error, release the buffer and
skip the action and tuple end. The model checks the release call and its
arguments. The allocator itself is a stub.

[control.rs](control.rs) decodes the named fixtures into typed Serde
values. For mode 0 the named serializer, forced byte mode with address
newtypes and the action-wire crate must all agree. For modes 1 and 2
the Rust control serializes real tuples of two u8 values and an action
using forced byte mode. All-byte positive controls change from a short
array to a bin object at 128. These comparisons do not test the node's
parser.

Runtime logs: [validation.txt](validation.txt) includes the offline
comparison, input hashes, 77 passing crate tests and Clippy results.
The initial strict run failed on manual ceiling division in the
broadcaster test. Using `stop.div_ceil(2)` preserves the failure index
for all 224 recorded errors and unblocks the strict rerun.

An earlier layout experiment used 92 variant names with a 134-value
vote discriminant, a separate spot serializer and unit stand-ins for
unexercised variants. Its [object output](unmatched.txt) compares one
32-bit word with 161 and spans 118 bytes. The target spans 143. The
experiment is separate from the typed control and earns no identity
credit. Whole-component identity remains open.

## Reproduction

From the repository root use the [signer entry](../../RE-010-node115-action-signer-entry/README.md)
offline dependency cache, including Serde 1.0.217 and rmp-serde 1.3.0.
The signer build prepares the domain-proof target if needed.

```sh
d=research/work-items/RE-010-node115-action-inner-writer/only-bytes
bash "$d/build.sh"
python3 -B "$d/probe.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --locked --offline --manifest-path src/action-wire/Cargo.toml
cargo +1.95.0 clippy --locked --offline --manifest-path src/action-wire/Cargo.toml --all-targets -- -D warnings
```
