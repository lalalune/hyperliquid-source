# RE-010 #3924 · SendToEvmWithData handler in arm 75

Component `action-dispatch` on Linux x86-64 node #115 only.
Artifact `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The independent MIT probe uses source and comparison tools from base
`7f21f18d2f99514a8d8d5c84635931ecb883bada`. The three assigned ranges
were still missing in the action-dispatch inventory at
`9a2a6afe921c4a56ff61f620fda1fd5f4cac156f`.

## Result

[send.rs](send.rs) reproduces the three complete handler FDEs. The only
fields excluded from the byte comparison are compiler-emitted four-byte
PC-relative operands. Applying each operand's role-specific destination
to a separate copy of the object text reproduces all **7,993 bytes**.
These are static comparisons, with no claim for the whole component,
its dependencies, the linked ELF or a progress gate.

| Profile | Captured VA range, end excluded | File offset | Instructions | Unplaced raw equal | RELA fields | Equal outside fields | After placement |
|---|---|---|---:|---:|---:|---:|---:|
| Central | `0x2c33880..0x2c343a9` | `0x2c32880` | 555 | 2,664/2,857 | 50 | 2,657/2,657 | 2,857/2,857 |
| Timed | `0x5577ed0..0x55788d8` | `0x5576ed0` | 465 | 2,456/2,568 | 37 | 2,420/2,420 | 2,568/2,568 |
| Recording | `0x55774c0..0x5577ec8` | `0x55764c0` | 465 | 2,456/2,568 | 37 | 2,420/2,420 | 2,568/2,568 |
| All three | | | 1,485 | 7,576/7,993 | 124 | 7,497/7,497 | 7,993/7,993 |

No handler is raw-equal before placement. [rebuilt.hex](rebuilt.hex)
holds the unplaced compiler text in table order. The
[shard](../../byte-windows/action-dispatch-ad23-evmsend.json)
references exact slices and relocation records. [objects.json](objects.json)
contains the relevant intact compiler objects, including controls.
[records.json](records.json) includes raw bodies, hashes, full difference
lists, decoded guard and call offsets, concrete role bindings, CFA programs,
CIEs, exception data, branch traces and fixture-independent field checks.

## Caller and callee evidence

[The entry inventory](../RE-010-node115-action-entry-inventory/entries.tsv)
identifies these wrapper and handler pairs. Its open edge is resolved here
through each intervening call. Each witness is decoded in a complete FDE.
An additional router call goes directly to each handler. The two columns
on the right are the preparation and state-commit destinations.

| Profile | Wrapper → guard | Direct router call site | Prepare | Commit |
|---|---|---|---|---|
| Central | `0x2c04350 → 0x2399250` | `0x2bdbdc8` | `0x2c36330` | `0x2c343b0` |
| Timed | `0x54fb060 → 0x58c17e0` | `0x55f9cc4` | `0x557cfa0` | `0x557ac40` |
| Recording | `0x553b0d0 → 0x58c1870` | `0x55fad94` | `0x557d3e0` | `0x55788e0` |

The wrapper-to-guard calls are at `0x2c046b1`, `0x54fb6a3` and `0x553b713`.
The guards reach the handlers at `0x239926d`, `0x58c17fd` and `0x58c188d`.
For each profile an independent send-asset caller reaches both destinations,
and a system caller also reaches commit. The [preparation packet](../RE-010-i3924-ad23-vmparse/README.md)
covers the three 1,074-byte callees separately. The commit FDEs span
8,056 bytes centrally and 9,046 bytes in each other copy. This probe
checks those callees' identities and arguments. Their internal state
transitions remain outside this claim.

Every projected destination is fixed by role before placement. The
verifier checks ELF64 architecture, release, digest, complete FDE lengths,
STT_FUNC extents, decoded instruction boundaries and RELA records.
Every operand is zero in the object, has addend −4 and ends at its
instruction boundary. Kinds 2, 4 and 9 correspond to PC32, PLT32 and
GOTPCREL. The placement rule is `S + A − P`. No other byte changes.
No branch displacement is ignored.

The linked GOT maps token lookup to `0x46dbba0`, recipient parsing to
`0x44daf80`, the address formatter to `0x5bb78a0` and formatted writes to
`0x1680500`. The verifier checks the allocator family and Rust panic
helpers through the linked slots. It resolves `memcpy` and
`_Unwind_Resume` through dynamic symbol relocations. It checks constant
contents and child relocations in the formatting tables, including the
pinned compiler's string formatting source location. The actual input
selects the byte-buffer vtable. Its clone and release operations are
indirect calls at offsets 0 and 32. No concrete runtime vtable is assumed.

The 135-byte synthesized-asset drop functions at `0x2c9d860` and
`0x5638f70` and the 736-byte action clone at `0x567a040` independently
match after operand placement. The central handler inlines the clone.
The other two call it directly. These helper comparisons receive no
additional registry credit here.

## Observations and interpretation

The area and variant names follow the entry inventory. The Rust type names,
borrow scopes and generic structure are inferences. In particular,
`Cow::Borrowed` produces the observed separate exception cleanup without
requiring a second allocation. These bytes do not uniquely identify how
the original source expressed that lifetime.

1. The handler copies a 184-byte action, including four string headers
   with independent storage and a cloned byte buffer. The token and
   recipient have separate 100-byte limits. Both length failures emit
   tag `0x158`. The suspended flag is at `+0x42ac` centrally and in the timed
   layout, or `+0x4e1c` in the recording layout. Suspension emits `0x108`.
   Lookup uses state `+0x90`. An unknown token emits `0x107` with an owned
   name.
2. State `+0x80` holds the optional special-token index, with the value at
   `+0x88`. A match formats twenty `0x22` bytes. Otherwise the address is
   byte `0x20`, eleven zeros and the big-endian 64-bit token index. The
   synthesized record supplies six consecutive string references in order
   of destination, source DEX, literal `spot`, token, amount and an empty
   source subaccount.
3. The recipient parser receives the string and encoding. Its success
   sentinel is `0x1a2`. An error copies the 112-byte result. Gas at or
   above `0x0ccc_cccc_cccc_cccc` yields `0x154` with the rejected value.
   The ordinary limit of 1,000,000 is inclusive. Larger values below
   the first cutoff yield `0x15e`. Data above 1,024 bytes yields `0x157`.
   Diagnostic fields on the length failures are observed as header
   addresses before cleanup. The probe records them as opaque pointers,
   never dereferences them and makes no post-return lifetime claim.
4. Preparation takes the state, six string references and an 88-byte
   optional payload. The first 84 bytes comprise the second buffer clone,
   32 parsed bytes, gas, nonce and destination-chain ID. Four padding bytes
   have no asserted value. A failed preparation copies 112 bytes at
   result `+16`. Success transfers 184 bytes from `+8` through two copies,
   then commits with the original user and present nonce. Commit writes
   directly to the caller's response slot.

## Validation and remaining work

[fields.py](fields.py) tracks byte origin through loads, stores, register
copies, explicit call contracts and selected branch edges. It checks 24
field paths in every linked and compiler body. These include the three
early errors and seven later outcomes for each of the three special-index
cases. The string-copy paths assume successful, nonempty allocations.
A separate graph check gives 32 central and 31 traces in each other copy.
These are projected branch and call sequences. It skips ordinary
allocation, copy and free events, preserves both indirect transfer copies
and counts frees on exceptional paths. Those traces are structural paths
and may include infeasible combinations. No target instructions run.

Every call with a nonzero unwind landing is checked. The counts are
16, 12 and 12. The linked and compiler LSDA records, CIEs, personality,
filters and cleanup paths agree. The central CFA programs agree exactly.
The other two compiler records end with four additional `DW_CFA_nop`
bytes, classified as object padding by `tools/unwind_compare_115.py`.
Both raw forms are retained. No code bytes are affected.

The central calls at `+0x7b2` and `+0x8bb` reach the cleanup jump at
`+0x97f`. The parser and second byte clone instead land at `+0x981`.
Both other profiles call prepare and commit at `+0x729` and `+0x832`.
Their landing at `+0x8c8` jumps to the parser and second clone landing
at `+0x8ca`. Both paths release the synthesized asset before the first
byte clone. This distinction exposed the two-byte miss in the
single-scope trial.

[boundary.rs](boundary.rs) and the opaque preparation and commit functions
preserve the call ABI for the measured body. They are comparison
boundaries. [cases.rs](cases.rs) supplies synthetic replies and panics for
the four stages, exercises limit and Unicode cases, checks six outgoing
strings and forwarded payload and nonce, and counts releases after success
and each failure. The tests exercise only the new Rust probe.

[sidecars.py](sidecars.py) follows the five writer and debug callbacks
from the outer formatting tables, then verifies the three additional
callbacks reached through the inner string writer table. The inner
`write_fmt` slot points back to the same function. Each callback's
compiler symbol, body extent, static PC-relative fields and unwind record
are checked. These are 16 distinct FDEs, shared by timed and recording
for one set of eight. Their dependencies extend beyond the handler
boundary. For example the probe records each string reserve helper's
142-byte FDE identity without comparing its body.

The byte checks change one bit at every one of 7,993 target offsets.
All 7,497 ordinary changes fail direct comparison. Each of 496 operand
changes fails the independent destination check. Moving the expected
destination by eight fails 124/124 placement checks. Each profile also
rejects mutations to its CIE, CFA and LSDA. The field and route checks
reject another 286 perturbations in aggregate, including reversed
branches, altered limits, changing the nonce register, wrong `spot` or
copy sizes, broken release slots and lost exception coverage.

Four separate source builds preserve the earlier near matches and a
deliberate limit error. The records retain the exact emitted bodies.

| Trial | Profile | Result |
|---|---|---|
| Gas limited to 999,999 | Timed | One ordinary byte differs at `+0x487`. |
| Pass the asset directly | Timed | 2,566 bytes, missing the separate cleanup jump. No aligned score. |
| Declare the borrow when it is assigned | Recording | The result discriminant check differs at `+0x72e`, `+0x735`, `+0x737`. |
| Use a direct recipient check | Central | The exceptional cleanup ordering changes 48 ordinary bytes, beginning at `+0xaa1`. |

## Reproduction

Run from the checkout root on Linux x86-64 with the pinned artifact,
Rust 1.95.0, Cargo 1.95.0, LLVM 22.1.2, Python 3.12.3, Capstone 5.0.7
and an offline Cargo cache for [Cargo.lock](Cargo.lock). The Rust
probe uses `bytes` 1.11.1 and `tikv-jemallocator` 0.6.0. A C toolchain
and make are needed for the jemalloc build. An isolated target directory
avoids duplicate dependency libraries from other Cargo profiles.

```sh
p=research/work-items/RE-010-i3924-ad23-evmsend
export CARGO_TARGET_DIR="$PWD/work/evmsend/target"
export CARGO_BUILD_JOBS=1
python3 -B "$p"/verify.py --rebuild
python3 -B "$p"/verify.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) records the actual flags and results. The
first command builds the dependency libraries in locked offline release
mode. It then compiles the handler twice in separate temporary directories
per profile with `-Copt-level=3 -Ccodegen-units=8 -Coverflow-checks=yes
-Clto=thin --emit=link,obj -Csave-temps`. The sysroot's Rust source prefix
is remapped to the documented compiler commit. The complete selected
object and its formatting companion must repeat byte for byte. Only
the synthetic Rust tests run. All four tests passed in each of the three
profiles. The second command uses the saved compiler objects to repeat
the checks without building Rust. The `--record` option
rebuilds and replaces this packet's generated records and shard.

The next question is whether the three downstream commit functions can
be independently reconstructed through the balance and state changes that
follow successful preparation. This packet makes no runtime, network,
chain, hosted CI or complete-node claim.
