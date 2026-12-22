# RE-002: published Rust 1.95.0 sysroot bodies left in node 115 (residual scan)

- Component: rust-alloc lead (also rust-core, rust-std, compiler-builtins). Issue: #11390 (part of #3929).
- Target: Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301, read as
  data and never executed.
- Claim status: inventory only. No window is registered, moved or retagged; no gate changes.
- Inputs: the 27 rlibs of `rustc +1.95.0 --print sysroot` for x86_64-unknown-linux-gnu (names and SHA-256 in
  [summary.json](summary.json)), unpacked with `ar x` into a temporary directory; node FDEs through the
  RE-001-node115-alt-l1map-insert `Target` helper; the live registry (research/byte-windows.json and shards).

## Question

Issue #11390 lists register the 23 functions that match published objects as open. Does any node function whose
bytes equal a function of the published sysroot still lack a registered window?

## Method ([scan.py](scan.py))

1. Every defined FUNC symbol of at least 8 bytes in the 346 ELF members of the 27 rlibs is a candidate body.
2. A node function is a hit when one complete `.eh_frame` FDE has the symbol's length and every byte is equal except
   the 4-byte fields that the object relocates. Bodies that are half or more relocated bytes are skipped.
3. `scan.py` without flags checks that each hit lies inside one registered node115 window and counts the covering
   windows' tags. [firstparty.py](firstparty.py) breaks down the hits whose window has no dependency tag.

## Observations ([hits.tsv](hits.tsv), [summary.json](summary.json), [offline.log](offline.log))

- 1,569 node functions (149,789 B) equal a published body outside relocated fields.
- All 1,569 lie inside registered windows; `uncovered` is empty. Nothing from the published libraries is left to register.
- 186 of the covering windows (4,655 B) carry a first-party component and no dependency tag: 183 are 25-byte, 2 are 20-byte
  and 1 is 40-byte. The 25-byte bodies are serde `Visitor::expecting` functions (a `Formatter::write_str` of one
  static string); they equal `Display::fmt` bodies of core/std error types only because the string address is a
  relocated field.

## Inferences

- The issue item is closed: the published-object part of core, alloc, std and compiler-builtins is fully registered.
- Equality outside relocated fields is not identity. The 186 first-party windows are not mis-tagged by this evidence:
  their string operands name first-party type names. They were not re-checked operand by operand here.
- The rlib named in `hits.tsv` is the first one (sorted by name) that gives the body. Generic code is emitted into many
  rlibs (for example 82 hits first appear in libproc_macro, which the node does not link as a crate), so the column
  says where an equal body exists, not which crate defines the function.

## Unknowns

- Hits with heavy relocation (half or more of the bytes) are skipped and not counted.

## Replay

```sh
sh research/work-items/RE-002-node115-sysroot-published-residual/replay.sh   # needs rustc +1.95.0 and ar
python3 tools/run_tests.py --only tests/test_node115_sysroot_published_residual.py   # no toolchain needed
```
