# RE-012 · #3911 · Which AlertConfig does 0x47613c0 describe?

Transport ownership review against 3a2ab957b183a2955a8848616ff36a956d078d9c.
Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. Addresses are ELF virtual addresses mapped through PT_LOAD.

## Result

The MessagePack branches of the initial and reload decoders agree on a one-field schema, the error for zero
elements and the exact formatter slot. The line identifies a transport **use**
through a tracker. The defining module remains unproved. Retain the published
R1 / T4 reviewed transport ruling in RE-001-node115-ownership-rules/answers.tsv
with its original limitation from RE-001-node115-identity-gate-scopes. No new
File ruling, reassignment, byte credit or gate change.

## Observations

- FDE at 0xefeed0 covers [0x47613c0,0x4761424). The call at 0x4762aa4 and
  jump at 0x476146d reach it. The same decoder calls the latter visitor at
  0x47628c2. The decoder entered from 0x477387a references
  `bucket_limit_mult_threshold` twice. The error body materializes zero,
  the descriptor at 0x6496320 and table at 0x6496330. The descriptor resolves
  via RELATIVE to **33 bytes** at 0x7e13c6, exactly
  `struct AlertConfig with 1 element`. The plural wording in answers.tsv is
  imprecise. The body references the invalid-length template at 0x44a7ff.
- At 0x59db919 and 0x59dbba9 the receiver argument is base+0x28.
  Both sites pass 0x64b6f68 (net_utils/src/rate_limiter.rs:131:20) as RSI
  into 0x57d32a0. The latter saves RSI in R14, passes it in RDX to
  0x50dd140 at 0x57d335e and on the even-tag path stores the returned RDX
  at receiver+0x18 (outer+0x40). The line is supplied before that store.
- On the MessagePack branch, 0x50dd3da calls 0x4bd33e0. That decoder references the same key twice
  and passes zero, descriptor 0x64997a8 and table 0x64978f8 to 0x47d2d20.
  Here the 33 bytes start at 0x90fc44. Both tables have null drop, size 16,
  alignment 8 and the **same** method at +24 (0x5c4f180). Both paths use
  GOT slot 0x64df6c8 and template 0x44a7ff. The key references are separate
  instructions, so the schema inference does not depend on literal adjacency.

## Inference and limits

R1 applies directly to the specialized error body despite its dependency tag.
The reload path supplies matching data to a generic error helper. This is
strong evidence for the same wire schema, insufficient to distinguish two
declarations with identical fields and derive names. The line marks a call
on the enclosing tracker. No line in this trace identifies a method on
AlertConfig itself, its own reader/writer or an inlined method at its field.
Under File and R3/R6, forwarding a caller location through a typed file
reader cannot establish the declaration. No independent T1, two-unit writer
bracket (T2) or exhaustive holder census (T3) is claimed. Next check for
a qualified type path or a method on the decoded value carrying its own
line. Only the listed edges were tested, with no whole-program xref claim.

## Reproduce

From repository root with Python 3.12.14, Capstone 5.0.7, pyelftools 0.33
and installed rustup 1.95.0 with Linux x86-64 target (tested on macOS):

```sh
p=research/work-items/RE-012-i3911-115-47613c0
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
python3 -I "$p/replay.py" | diff -u "$p/offline.log" -
```

The optional first argument is a read-only repository root for detached
review. Replay builds only probe.rs in temporary directories using
`rustup run 1.95.0 rustc --crate-type lib -O --target x86_64-unknown-linux-gnu --emit=obj probe.rs`.
No linking, target execution or Cargo dependencies. The independent Rust
model uses an opaque output pointer and unresolved report sink. A second
entry keeps the sink generic. Earlier experiments returning an aggregate
with a literal zero produced 70 bytes, and a public sink with an explicit
output pointer produced 101 (indirect call). Neither was aligned or padded.

## Evidence

offline.log records the original slices from harness-rematch-01.json and
its prior_candidate, all hashes, instruction sites and two identical builds.
The original harness compares 79/100 raw (historical 4/6 references agreed).
RE-006-i3911-transport-scope-placement already reaches 100/100 using target
operands. The new unlinked body independently reproduces the prior object
slice, 79/100 raw and 76/76 outside six four-byte fields at decimal offsets
15,27,47,69,81,91 (PC32,PC32,GOTPCREL,PC32,PC32,PLT32, all addends -4).
No placement. The new comparison follows both previously uncertain data
references through the object's own absolute relocations. It checks the
string, table layout, template and 16-byte adapter at 0x4785e10.
Changing only AlertConfig to OtherConfig preserves the entire object body
and table shape but fails the descriptor check. Substituting the descriptor
for the line destination also fails.

The model's terminal method is 19 bytes versus 23 in the node. A separate
writer probe reaches 23 with different register choices. Neither establishes
method equality. Sink, numeric formatter, indirect destinations, full layout,
unwind equivalence and linkage remain open. No runtime behavior was tested.

The calls at 0x477387a and 0x50dd3da belong to the alternate .rmp paths.
The file readers also have separate JSON calls at 0x47737fe to 0x47798c0
and 0x50dd35e to 0x5257fc0. See the existing
[configuration file](../RE-012-node115-ip-config-file/README.md) and
[configuration reader](../RE-012-node115-ip-config-reader/README.md) analyses.
The MessagePack evidence alone does not establish the same decoder for JSON.
