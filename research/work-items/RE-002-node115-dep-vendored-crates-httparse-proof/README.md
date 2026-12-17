# RE-002 #3929 node #115 httparse response caller and source coordinates

Linux AMD64, node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277`. Scope is the existing
`node115-ovf-vendor-2e57c60` window and its native edges. No new coverage.

## Observations

RE-002-node115-vendor-inventory lists src/iter.rs and src/lib.rs without a
version. RE-002-build-provenance reports two occurrences and first vendor
directory at file offset 0x435a9a. The two full paths addressed by the four
Location records begin at 0x446fcd and 0x435a7d respectively. Neither path
contains a version. The earlier response-line packet covers parse_reason and
parse_version. Here the surrounding Response parser calls parse_reason directly.

The 1,199-byte Response::parse_with_config_and_uninit_headers object code is
identical across both rebuilds. Each differs from #115 at 43 bytes, all
within the same eleven four-byte relocation operands. For each RELA with
addend -4 the verifier checks the corresponding instruction ending at the
field boundary and follows the target operand. Three PLT32 calls reach
catalogued parse_code, parse_headers_iter_uninit and parse_reason FDEs.
Four GOTPCREL calls use two RELATIVE slots leading to add/sub overflow
messages. Four PC32 LEAs lead through RELATIVE pointers to file strings.
The verifier also follows the object Location pointer relocations and compares
the complete remapped path, line and column. It checks seven FDE ranges
against the encoded PC-relative starts and sizes and checks direct branch
boundaries in the parser and both caller result branches.

| Source | #115 and 1.9.4 line,column | 1.10.1 line,column |
|---|---|---|
| iter.rs | 88,9 and 172,40 | 96,9 and 180,40 |
| lib.rs | 747,19 and 760,29 | 700,19 and 713,29 |

The latter pair corresponds to subtraction of remaining length and addition
of parsed header length. Flipping bit zero of the first target record's line
in memory fails the same comparison even with identical code.

The caller FDE at 0x2e77b10 references hyper-fork/src/proto/h1/role.rs
under z_forks at 1127,17 and the string Response.parse. At 0x2e77dc0 it
calls the parser after storing 100 at [rsp] and passing rsp+0x2f0 in r9.
The callee pushes five registers, reserves 80 bytes and reads [rsp+0x80],
accounting also for the return address. It saves r9 and that word as a pair.
The caller tests the output at rsp+0x170 against zero and then two.

## Interpretation and limits

The signature and argument pair support a 100-element uninitialized header
slice on this call path. The coordinates favor 1.9.4 over stock 1.10.1 for
this parser and narrow the catalogue's ambiguous code match. Other releases
or modified sources preserving these sites remain possible. The path prefix
was explicitly remapped. No hyper fork revision, private options, lockfile,
production flags, complete helper equivalence or runtime behavior is proven.
Direct callee names rely on catalogue attribution. Overflow helper semantics
are inferred from message prefixes and shared dispatch. No full link replay.
An exploratory standalone 1.9.4 opt-level 3 build also emitted a 2,606-byte
header helper versus 2,607 in #115. Opt-level 2 emitted a 1,203-byte response
body for both versions. These probes do not reproduce the full vendor build.

## Offline replay

Use Python 3.12, versions in offline.log, existing FDE index and the two
MIT OR Apache-2.0 crates.io archives in one directory. The verifier checks
their SHA-256 pins before extraction. It compiles only the library sources
with rustc +1.95.0, edition 2018, opt-level 3, overflow checks, std and
httparse_simd. No build scripts or captured programs run.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-httparse-proof
python3 -B "$p/verify.py" ~/.cargo/registry/cache/index.crates.io-* >work/httparse-replay.log
cmp "$p/offline.log" work/httparse-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
