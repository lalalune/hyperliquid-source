# RE-002 #3909 · Which constants failures reach the lazy initializer?

Linux x86-64 node #115, SHA-256
**a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301**.
Linked ELF VAs. Independent global-constants parser and selection tests.
Baseline 388bcf04f912deda0e7d9377082bec4303dd917f.

## Observations

[Raw instructions and relocation checks](offline.log) show three uses of
79 with different consequences.

* The initializer calls 0x17783e0 at 0x1778698 and stores AL at +0x48.
  The outer file read selects 33 on NEG overflow at 0x1778452. Otherwise
  0x17784ae calls the document parser, whose nonzero tag selects 33
  at 0x1778529–31.
* A quoted explicit name goes through 0x1777149 → 0x1774100. Error tag
  one goes via 0x1777184 and 0x17770fc to marker 79 at 0x177713a.
  At 0x17730f8–108 this becomes error tag one. Both object (0x177792c)
  and sequence (0x1777a5e) take error paths before a default can run.
* The separate object slot at rsp+7 starts at 79 (0x1777277). Only
  success writes the parsed byte at 0x177793c. On closing brace, a
  still-missing value calls 0x1773fd0 at 0x1777a3b. Empty sequences
  call the same reader at 0x1777a21.
* Both file reads resolve to 0x5ca4940. After 0x5ca4c08, failed UTF-8
  validation selects 0x64c2dd0 only if the read itself succeeded
  (0x5ca4c40). Either error writes the high-bit-only sentinel at
  0x5ca4c69. In the fallback reader NEG overflow jumps to 0x1774061,
  selecting the I/O unwrap at 0x177408a before trim or classification.
  Only a successful read can yield classifier byte 79 at 0x177403c
  and reach VariantNotFound at 0x17740b1.

## Newly resolved caller condition

The key comparison at 0x1777357–6d separates aws_name from ignored
fields. Ignored string values (0x1777649) and keys inside ignored
objects (0x177783b) both call 0x5c56dd0. Its escape table dispatches
u to 0x5c56e6c. The four-digit decoder checks signed table entries,
then stores a u16 and success tag zero. At 0x5c56e77 only the tag is
checked before scanning resumes. No surrogate pairing occurs. Successful
skip with empty nesting stack reaches 0x1777942 and returns to the key
loop without writing rsp+7.

Consequently an ignored lone surrogate escape can expose either fallback
panic. The old parser decoded the ignored string and returned 33 instead.
The fix skips these strings while requiring four actual hex digits
(unsigned Rust integer parsing also accepts a leading plus). Decoded
names retain scalar validation. The existing two unwraps and LazyLock
already implement the downstream selection.

## Evidence and replay

[Offline tests](tests.log) preserve the base failure and updated results.
To repeat the failure, add only src/global-constants/tests/selection.rs
to a checkout of the baseline and run the focused Cargo command below.
The nine subprocess cases each force the production cell with synthetic
files under a temporary HOME. Panic cases repair the file and check
persistent poison. These run only the independent Rust implementation.

From the repository root with Python 3.12.3, GNU binutils 2.42 and Rust 1.95.0:

~~~sh
set -e
p=research/work-items/RE-002-node115-constants-poison-unwind/selection
mkdir -p work/selection
export CARGO_TARGET_DIR=$PWD/work/selection/target TMPDIR=$PWD/work/selection
python3 -B "$p/probe.py" > work/selection/replay
cmp "$p/offline.log" work/selection/replay
cargo test --offline --locked --manifest-path src/global-constants/Cargo.toml --test selection -- --test-threads=1
cargo test --offline --locked --manifest-path src/global-constants/Cargo.toml -- --test-threads=1
python3 -B -m unittest tests.test_constants_process_initializer_115 tests.test_global_constants_115 tests.test_constants_json_default_order_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

13 shifted destinations rejected, 84 escape entries and both 256-entry
hex tables checked. Two regressions pass alongside 15 prior Rust tests
and 12 Python checks. Branch interpretation is manual. The probe keeps
instruction bytes and omits unrelated symbol annotations. No masks,
captured execution, byte-equivalence or gate claim. Runtime unwind policy
and other JSON error paths remain open. A next check is the depth limit
for nested ignored containers.
