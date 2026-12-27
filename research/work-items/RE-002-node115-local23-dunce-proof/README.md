# RE-002 #3929 · dunce and the node #115 debuglink canonicalization caller

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `2730dc4115d00be2e87b87d8072dd0ff08347a48`. Non-UI, offline static
analysis. Changes are confined to this packet. Addresses are ELF VAs.

## Attribution test

The independent `src/node115-l1-block-number-precompile` lock connects
alloy-sol-types through the alloy-sol-macro 1.8.1 proc macro and its input
parser to vendor/dunce-1.0.5 (CC0-1.0 OR MIT-0 OR Apache-2.0).
In alloy-sol-macro-input-1.8.1/src/input.rs, parse_abigen treats a nonempty
trimmed string outside the brace/bracket cases as a file path. It joins
relative paths to CARGO_MANIFEST_DIR and calls dunce::canonicalize(&p)
before read_to_string. This establishes a host-side use site. The
precompile lib.rs imports SolValue and does not itself invoke sol! on a
file. The lock does not show that the branch ran.

On Linux the inline wrapper delegates to fs::canonicalize. The independent
object probe in verify.py uses the parser's &PathBuf argument shape.
Both exported functions load +8 and +16 from RSI, pass pointer and length
in RSI and RDX, and tail-jump through exactly the same std::sys::fs
canonicalize GOTPCREL relocation. All 17 bytes agree. This controlled
build cannot discriminate the two source spellings. It does not reproduce
the target build flags or prove presence or absence of dunce in #115.

## New caller binding

The earlier RE-012-canonical-path-owned-result-115 packet covers the
realpath adapter. RE-001-node115-utils-two-word-fastpath/cstring-adapters
covers the allocating helper. This check binds the two routes from the
same **.gnu_debuglink** lookup in the Cache::with_global candidate at
0x5c6c280, including the callback passed on the cold edge.

* The length-14 comparison at 0x5c6c775 and bcmp at 0x5c6c790 use
  0x949af3. Equality reaches 0x5c6cc72. After section bounds checks the
  first NUL at index i branches to 0x5c6cd31. The caller checks room
  through (i & ~3) + 8, consistent with a padded filename and four-byte
  checksum. This does not establish checksum validation. The subsequent
  path length comes from frame -0xf0, independently of i in R15.
* At 0x5c6cd59 unsigned lengths through 383 take the stack path. memcpy
  copies from the pointer at -0xe0 to -0xed0. The caller appends zero
  and passes length + 1 through 0x64e0a30. Tag 1 selects the static NUL
  error. Otherwise RSI receives the checked pointer and RDI addresses
  frame -0x578 at the direct call 0x5c6cdf1.
* Length 384 and above branches to 0x5c6fb00. RCX receives 0x5cad650,
  RDI the same result address, RSI the original pointer and RDX the
  length. The call at 0x5c6fb1f enters 0x5c78b50. It saves RCX in R15
  and invokes R15 at 0x5c78b91 on conversion success with the C string
  pointer in RDX. The 27-byte Fn adapter moves RDX to RSI and calls
  0x5c9f510, the same direct destination as above. This resolves the
  callback even though its argument passes through an indirect call.
  The destination calls realpath(path, NULL) through 0x64ec990.
* Both routes join at 0x5c6cdf6. The signed-minimum first word selects
  io::Error drop on -0x570 and a jump to 0x5c6d7da. Success reads the
  pointer at -0x570 and length at -0x568 before testing for leading '/'.
  This is evidence for a standard-library debug symbol lookup consumer.
  It gives no independent target attribution to the proc macro.

## Proof and limits

The verifier reads the FDE PC-relative start and range fields directly
using the pinned ELF's signed four-byte encoding. It validates both
SHA-256 values for each dep-rust-std.json pair, counts differences itself
and checks the raw ranges without masks. The prior compiler placements
and inferred labels are inputs. The exact FileAttr sibling at 0x5c78cd0
supplies the constructor slot via 0x5c78ce9. The PathBuf helper supplies
the shared error address via 0x5c78baf, independently backed by a RELATIVE
pointer to the 42-byte diagnostic. Exact linked Fn, canonicalize and
io::Error drop bodies supply the other destinations.

For six initially zero fields the checker calculates signed destination
minus next PC, without reading the measured operand as its own solution.
The three caller spans match 157 + 87 + 41 = 285 bytes after resolving
five fields (13 differing bytes). The helper recheck matches 184/184
after the sibling binding. Six individually corrupted placements fail,
including substitution of FileAttr for PathBuf and the next function for
the callback. Full hashes, field bytes, branch samples and controls are
in [offline.log](offline.log). The helper is prior work. No new coverage
credit is claimed. The six fields leave 646 differences in the
15,901-byte historical caller. At `3a2ab957b183a2955a8848616ff36a956d078d9c`
the [sysroot placement](../RE-002-i11390-rust-std-relocations-wave1/README.md)
already matches the full caller and helper. The replay authenticates
both current bodies before testing the six predictions on their preserved
inputs. Using the current bytes for the experiment would leave no open
fields and fail the original 659 and 3 difference checks.
The original dependency graph, build flags, other callers and unwind
behavior remain open.

## Offline replay

Use Python 3.11+ with pyelftools (tested with 0.33), installed rustc
1.95.0 and the x86_64-unknown-linux-gnu standard library. The probe only
emits an rlib and object in temporary storage under work/. No node or
probe execution. The isolated worker replay used a temporary copy of the
checker with read-only repository inputs mounted by relative names.

```sh
p=research/work-items/RE-002-node115-local23-dunce-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```
