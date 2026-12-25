# RE-011 #3918 storage value error display

Component evm, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4c2ccf620712fe876d1400366eaa077eaaef7e35`. All addresses are
linked ELF virtual addresses. Static reads only. Only independently authored
Rust was run, using synthetic values. No new dependencies or lockfile changes.

## Reproduce

From the repository root with Python 3.12.3, pyelftools 0.33, Capstone
5.0.7, rustc and Cargo 1.95.0 on Linux x86-64, run

```sh
mkdir -p work/i3918
p=research/work-items/RE-001-node115-storage-value-decode
q=$p/storage-error-display
python3 "$q/replay.py" >work/i3918/display
diff -u "$q/comparison.txt" work/i3918/display
```

[Replay](replay.py) contains all rustc and cargo arguments. It builds an
rlib from the decoder, then two optimized PIE objects from
`src/node115-storage-value-decode/examples/storage_result.rs` and a
comparison object with ordinary String formatting. It runs the Cargo
example offline and locked in debug and release. The example is a bounded
adapter for present binary values. Its main function supplies fixed test
inputs. No database access or changes to the library API.

## Evidence

Change types: non-ui
Test results: [focused checks](tests.txt) replay the exact commands in
[the cursor packet](../binary-cursor-errors/README.md), including the parent
manifest and 9 tests per profile. The existing manifest pins lib.rs and
does not reference the new example. Repository make verify passed.
A separate make catalogue-check on the base reported stale
research/catalogue/byte-coverage.json before adding this example.
The generated file is outside scope.
Proof of change: [comparison](comparison.txt) records the original and new
formatter bytes, caller relocation, FDE extents, selected instructions,
error tables and synthetic output hashes.
Runtime logs: [offline replay](comparison.txt) includes failed controls
and sample results for both profiles. No target execution.

## Observations

The [table helpers](../../RE-015-node115-evm-db-table-helpers/README.md)
already identify the outer U256 wrapper and Base64. The [cursor
packet](../binary-cursor-errors/README.md) leaves the short payload
diagnostic packed. This replay follows the actual formatting callbacks.

* The call at 0x3d487a8 reaches 0x3d48180. The caller increments the
  returned tag at 0x3d487c3. On failure the wrapper stores kind 4 and
  tag 1 at 0x3d482cd..0x3d482dd. The example emits outer tag 2 for
  this error and 1 for the decoded word. Unsupported markers stay
  outside the adapter.
* The wrapper saves the original slice in r15/r14 before the call to
  0x3151e90. At 0x3d48208 it restores those two arguments for 0x4303530.
  Configuration 0x7bd3aa selects the standard alphabet and padding.
  The encoder uses the alphabet at offset 3 and writes 0x3d padding.
  The format at 0x4304a5 joins the two arguments with a colon and space.
  Thus a failed visitor includes even the suffix it did not consume.
* Slot 0x64e0a40 resolves to 0x5c3ee30. Its table at 0x944260 routes
  tags 0 and 1 to distinct prefixes with the same 0x5c3ed30 callback.
  Tag 6 forwards the string via vtable offset 24. The callback follows
  0x64df4b0 to 0x5ca84b0. Low bits 0 select a static descriptor,
  here 0x64622f0. Low bits 3 of 0x2500000003 select 0x5ca85bb.
  The upper word, clamped at 42, gives index 37. The length table
  at 0x94a580 gives 22 and the signed offset table at 0x94a6d0 gives
  0x9498f3, the bytes of “unexpected end of file”. The static descriptor
  instead supplies “failed to fill whole buffer”. Both display paths
  reach the same pad slot through separate instructions.

## Implementation and comparison

The independently written adapter maps the prior reader's errors to
the observed text, adds padded Base64 and retains kind 4. The differential
uses Python struct, integer conversion, Base64 and extracted error text.
401 unique inputs include empty input, all seven incomplete length headers,
195 truncated bodies and 198 complete bodies with two trailing bytes.
Replacing the packed error text, changing the kind or success tag, or
omitting the trailing bytes in a failure context fails comparison.
The target was not run. This validates the inferred contract offline.

At 0x3d4822c the native wrapper takes the address of 0x3d39fd0.
Ordinary String display compiled to a different register order and
a str Display call. The Encoded wrapper delegates directly to Formatter::pad.
The example's present function has a PC32 reference to this implementation.
The complete 20-byte FDE at 0x3d39fd0..0x3d39fe4 matches 16 bytes raw.
The only relocation is R_X86_64_GOTPCREL at +16, addend -4. Resolving it
to 0x64df720 matches all 20 bytes without masking. Its RELATIVE addend
is 0x167fa70. Replay verifies the symbol and all 1,065 bytes of that
callee against the existing rust-core placement. One-bit changes at
each of the 20 target offsets fail the resolved comparison.

## Results and limitations

Controller suggestion: retain the existing denominator. The independent
build and caller evidence can supplement the existing masked sibling
entry node115-upper-twin-3d39fd0. No new registration or gate requested.
The source type Encoded is a reconstruction choice. The example does
not claim native enum layout, allocation or unwind equivalence, complete
Base64 or wrapper code identity, or a verified general writer vtable.
Next trace the string markers' UTF-8 rejection diagnostics and cursor
effects through the same wrapper.
