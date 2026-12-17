# RE-009 · Checkpoint copy and removal retry bodies

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3` with local storage work.
Only independent Rust programs run. The captured ELF is read statically.

## Caller evidence

The [restore trace](../RE-009-node115-restore-height/README.md) and
[removal trace](../RE-009-node115-checkpoint-removal-retries/README.md)
supply the caller checks. At 0x1505ee6 the sidecar copier passes the
nine-byte copy_file and three f64 seconds at 0x465a18 (1, 5, 30).
0x1698c5e passes remove_dir with no delay override. The retry bodies
attempt the operation before looking at the delay slice. A null pointer
selects 0x467738 (0.001, 0.05, 1). A non-null empty slice makes no
further attempts. 0x1561385, 0x1561694 and the 0x156185c long-path
call use [duration conversion](../RE-001-node115-foundation-cadence/README.md)
through 0x64e0f70. Each failed attempt replaces the previous error.

The format template at 0x44b859 takes the operation, a debug slice
and the display of the final anyhow error. The vtable at 0x63fe758
has size and alignment 8. Its method at +24 selects 0x15ea310,
which writes Duration at 0x458ea8 and formats a single floating-point
field in parentheses. The inline and alternate debug branches use
the same numeric constants. The inferred tuple struct in main.rs
reproduces both the label and element shape.

## Complete comparisons

| Entry | Bytes | Raw equal | Relocations | Interpretation |
| --- | ---: | ---: | ---: | --- |
| 0x15612a0 | 654 | 580 | 19 | Retry copy with byte count |
| 0x1561530 | 1,080 | 954 | 32 | Retry recursive removal |
| 0x15eae30 | 182 | 166 | 4 | Debug list of delays |
| 0x15ea310 | 575 | 509 | 18 | Debug reference to one duration |
| 0x5cad7a0 | 8 | 4 | 1 | Long-path removal adapter |

The first two are shared first-party helpers reached by checkpoint
operations. The five comparisons cover 2,499 bytes. The existing ABCI
entry at 0x15ea310 and rust-std entry at 0x5cad7a0 keep their original
attributions. The three additional windows cover 1,916 bytes, with
1,700 raw equal and 55 four-byte relocation fields. The retries account
for 1,734 first-party bytes and the Rust core list for 182 bytes.
The verifier
decodes each FDE, follows compiled calls and data pointers and checks
linked function sizes. Each of the 74 four-byte relocation fields has
an independent destination check, including the end of the default
delay slice and floating-point comparisons with a trailing immediate.
One flipped bit at each byte position must be rejected.

[The exercise build](exercise.json) supplies both retries, the list and
the adapter. [The minimal build](minimal.json) supplies the element
formatter and independently reproduces the retries and adapter. Its
list inlines the builder and calls the element formatter directly.
The exercise build instead uses a vtable and has a shorter element
formatter. Each record preserves the hashes, original target bytes,
offsets into its own .hex file and excluded comparisons. No combined
executable match is claimed. The caller at 0x1505de0 differs in extent
and the parent helper at 0x15020f0 differs in the UTF-8 result test.
The synthetic file predicates have narrower scope. The database
crate's IO error interface and injected sleeps remain separate.

## Reproduce

Change types: non-ui

With Rust 1.95.0 and cached dependencies, run from the repository root.

```sh
p=research/work-items/RE-009-node115-checkpoint-retries
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The retries use only `duration_from_seconds` from cadence.rs. Replaying
both builds after the change to `parse_period` in `fe5e288d72` reproduced
the recorded JSON and hex output without changes.

[Offline logs](validation.txt) cover two build directories. Each exercises
a private synthetic tree, a missing source, a successful copy, empty
overrides, removal on either side of the 384-byte threshold, exhausted
real removal with the default delays and controlled failures through
the fourth attempt. Controlled copy attempts use zero delays. The
36-second failure sequence is checked statically. Exact timing, native
node execution and component identity remain open.
