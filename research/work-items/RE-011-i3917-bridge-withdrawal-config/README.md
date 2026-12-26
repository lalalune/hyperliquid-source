# RE-011 · #3917 · Finished withdrawals and the unknown-length buffer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
FDE `0x413b390..0x413b935` (1,445 bytes). Static analysis. No target execution.

## Question

The [exchange probe](../RE-002-node115-state-sequence-writers/) matched
this writer with an added inline attribute in rmp-serde. The
[unedited experiment](../RE-011-i3917-bridge-plain-sequence-writers/)
reported 1,455 bytes and left 1.3.1 untested. Does changing the published
release or earlier compiler inlining recover the missing match?

**No match.** Both 1.3.1 builds emit the same unlinked bytes as the
1,455-byte 1.3.0 build. Raising the cost threshold in the 1.3.0 dependency
moves the serializer configuration loads past the allocation as in #115,
but changes how the flags are packed.

| Input | Bytes | Allocation call offset | Configuration read | Unlinked suffix equal to prior probe |
| --- | ---: | ---: | --- | ---: |
| #115 | 1,445 | +211 | two words and a byte after allocation, mask 0xff0101 | reference |
| 1.3.0 default, 55 or 70, and 1.3.1 default | 1,455 | +231 | two words and a byte before allocation, mask 0xff0101 | 139 |
| 1.3.0 at 95 or 130 | 1,429 | +211 | dword and byte after allocation, no mask | 1,187 |

Offsets are decimal from the writer start. In #115 the indirect call at
`0x413b463` uses GOT slot `0x64df480`, identified by the earlier census
as the 128-byte allocation. The loads at +231, +235 and +244 read
serializer offsets 10, 12 and 8. The 95 build at +231 reads four bytes
at offset 8 together. Starting at +242 its remaining bytes equal those
from +258 of the prior unlinked writer. The common suffix is a diagnostic
only. The different lengths alone reject all candidates. No unwind,
helper, alternative window or gate credit is claimed.

## Reproduce

Use the local cached rmp-serde 1.3.0 and 1.3.1 archives and the dependencies
of the earlier exchange probe. The build checks both archive hashes. It
stages a separate harness with the original three codegen units, r-spot
feature, ThinLTO and overflow checks. The binary crate uses v0 symbols.
For 1.3.1 the two package constraints and [lock](1.3.1.lock) follow the
release. The dependency loses its byteorder edge. No library source changes.

```sh
p=research/work-items/RE-011-i3917-bridge-withdrawal-config
(cd "$p" && sha256sum -c MANIFEST.sha256)
export CARGO_BUILD_JOBS=2 JEMALLOC_OVERRIDE=/usr/lib/libjemalloc.so
bash "$p/build.sh" work/reseq70 70
bash "$p/build.sh" work/reseq95 95
bash "$p/build.sh" work/seq131-b 1.3.1
python3 -B "$p/verify.py" work/{reseq70,reseq95,seq131-b}/objects
python3 -B "$p/verify.py"
```

The 1.3.0 diagnostic builds use `-Zinline-mir-threshold` via
`RUSTC_BOOTSTRAP=rmp_serde` for that dependency only. This probes a
compiler choice. It supplies no evidence of #115's actual build flags.
The capture linker keeps the post-LTO objects. The local jemalloc library
path is for its build script. Nothing is linked into a runnable node.

The [log](offline.log) also compares the initial runs. `seq2` used the
earlier exchange build with `PLAIN_RMP_SERDE=1` and v0 workspace symbols.
`seq4` used threshold 130 and `dep-N` used N. `seq131` generated the
1.3.1 lock, reproduced with `--locked` in `seq131-b`.

The verifier identifies the probe by the iterator over UserNonce and
Time in its symbol, independently of length. It checks the target FDE
and raw digest, zeroes only the 21 four-byte fields of the prior census
for the suffix comparison and checks that unlinked digest too.
The two JSON files retain raw object bytes, symbols and relocation spans.
Pass `--write` with the 70 and 95 object directories in order to refresh
them. Fresh builds compare code and spans regardless of crate disambiguators.
