# RE-009 #3923 · Which ABCI LtHash calls survive a typed read, update and store link?

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base 1d7bf13cce. All addresses are ELF VAs. Scope is three abci
update paths. Out-of-lane calls are checked only as dependencies.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, libclang,
rustc 1.95.0 (59807616e). From repository root with the locked archives
cached, use two fresh directories directly under work/. A first run under
work/it25/clean1 failed because the existing RocksDB bindings resolve the
vendored c.h relative to that depth. No source or build system fix needed.

```sh
p=research/work-items/RE-009-i3923-abci-lthash-write-link
mkdir -p work
python3 -B "$p/build.py" work/abci25a
python3 -B "$p/build.py" work/abci25b
python3 -B "$p/paths.py" work/abci25a work/abci25b >work/abci25.log
cmp "$p/offline.log" work/abci25.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture added --save to paths.py. To populate an empty Cargo
cache first, run the following from root.

```sh
for d in RE-002-node115-thinlto-wave2-census/w2b RE-002-node115-thinlto-wave3-census/w3_alloy25 RE-009-i3923-abci-lthash-entry-link RE-009-node115-db-table-delete; do
    cargo +1.95.0 fetch --locked --target x86_64-unknown-linux-gnu --manifest-path "research/work-items/$d/Cargo.toml"
done
```

The [previous link](../RE-009-i3923-abci-lthash-arc-link/) supplies
archive verification, BLAKE3, the allocator, row crate and RocksDB
bindings. build.py compiles bitvec 1.1.1 and the two REVM 43.0.0 crates
against the writer's serde, avoiding incompatible serde trait identities
between locked graphs. The DB graph provides alloy-primitives 1.7.3,
rocksdb 0.21.0 and rmp-serde 1.3.0. records.json contains commands, hashes,
object fields, complete compiler, linked and native bytes, FDEs and site
tables. Static only. Unresolved externals are allowed at link time.
Neither linked output nor captured program is executed.

## Evidence

Each update now uses the same typed table for its reader, accumulator
and store. The Rust layout assertions put the DB at +32, lanes at +248
and counters at +2296 and +2304. The account comparison copies the
72-byte old value before comparing nonce, balance and code hash. Borrowing
it in an earlier isolated trial produced a 725-byte caller. The native
copy begins at 0x3c28e11. Key order, unobserved DB bytes, tracking enum,
record callbacks and error types remain hypotheses.

| Caller | Native call → store | Linked call → store | Native / Rust store bytes |
| --- | --- | --- | --- |
| Account 0x3c28d80 | 0x3c29062 → 0x3d49a60 | 0x22c62 → 0x261e0 | 1925 / 1821 |
| Bytecode 0x3c28a90 | 0x3c28d10 → 0x3d48af0 | 0x22f10 → 0x25330 | 1916 / 1790 |
| Slot 0x3c287d0 | 0x3c28a6b → 0x3d49270 | 0x2321b → 0x25a30 | 2021 / 1896 |

The six stores in the two images all have 14 call-site intervals.
The account and bytecode tables each occupy 87 bytes, slot 88. Their
bytes differ. paths.py requires omitted LPStart and type table, ULEB
encoding, ordered instruction boundaries and zero actions. Starting
from the actual pad of each selected call, the checker walks both sides
of local conditional branches to the ELF PLT entry for _Unwind_Resume.
Each sequence below ends with batch destruction followed by resume.

| Call inside a store | Calls before that suffix |
| --- | --- |
| Lookup | None |
| Either concatenation | Pair release and one sdallocx |
| Preparation or record | One or two sdallocx |
| Either serialization | One to three sdallocx across four local paths |
| Error cleanup | One or two sdallocx |

For example 0x3d49cfc and 0x3d49d5d land at 0x3d4a16c and 0x3d4a162,
then share the call at 0x3d4a174. Slot uses two sites, 0x3d499c6 and
0x3d499d5. All call 0x3d54580, as do the three readers. Their probe
counterpart is 0x248a0. The entry encoders use 0x3d102b0 and 0x218a0
instead. Both pairs of 48-byte functions have the same two deallocation
bindings. The six store concatenations reach 0x3d9e820 and 0x28fd0.
The node uses slots 0x64e7390, 0x64e7398 and 0x64e6f80 for create, put
and destroy. The probe resolves the corresponding named GLOB_DAT imports.
The write calls lie in zero-pad intervals. An uncovered instruction and
a zero-pad interval are kept distinct in the recorded site tables.

The native error site 0x3d49ee1 calls 0x3d57fc0 with rsp+0x30 after
inline tag tests. The probe at 0x26624 calls the outlined Result drop
at 0x24740. Equal outer cleanup call sequences leave the inner drop
unresolved. The traversal assumes returning cleanup helpers and does
not prove actual throw behavior, pointer identity or path feasibility.

## Implementation and comparison

Two independent three-unit ThinLTO links agree on the complete ELF hash
and all records. Among 24 target FDEs, zero are raw equal and 16 qualify
outside the compiler's four-byte relocation fields. These 16 give
5,635/6,241 raw bytes and 5,585/5,585 outside fields. The two pair drops
are distinct reached FDEs in both links. This is an integration comparison
with zero additional registry credit. The 42 direct call pairs from
callers, readers, entry encoders and key builders are checked at both
ends, including the three formerly external store edges. The checker
also validates 61 named import sites, the two BLAKE3 literal references,
CIE and CFI under the previous link's normalization, and 12 LSDA byte
comparisons totaling 364 bytes. Controls flip entry bytes and direct
displacements, shift import slots, exchange lookup and concat pads,
truncate LSDAs and mutate encoding and action bytes.

Eight size mismatches are retained whole without alignment or masks.
Besides the three stores, get_pinned 0x3d5e960 measures 569/576, write
0x3d5eba0 measures 365/368, and the account, code and slot serializers
measure 631/735, 441/569 and 283/472. Earlier isolated matches remain
separate. The [prior store packet](../RE-009-i3923-abci-lthash-stores/)
retains its original unequal candidates and decision checks. The lookup,
optional record and decode contracts, transitive calls, indirect error
dispatch, final placement, exact build graph and component denominator
remain open. No gate change. Next isolate the Result drop and compare
the inline tag dispatch with both serializer exits in each store.

### Follow-up with the write helper in the same link

Run once after the two builds above. The new subdirectories reuse only
their respective build's dependencies. The final rustc command repeats.

```sh
python3 -B "$p/optional.py" work/abci25a work/abci25b
python3 -B "$p/paths.py" work/abci25a work/abci25b --optional >work/abci25-optional.log
cmp "$p/optional.log" work/abci25-optional.log
```

The second experiment converts the serialization Result to Option before
taking the empty fallback. This changes code generation in the same unit.
The two new links agree with each other. The store sizes become 1847,
1891 and 1912 bytes in table order. Both modes still reach the same
serializer per row and all eight selected cleanup sites per store retain
the path sets above. The direct calls to 0x3d5eba0 at 0x3d4a091,
0x3d4910d and 0x3d49937 now correspond to a single 365-byte probe
function at 0x272b0. Its 293 bytes outside 18 relocation fields match,
as do 28 LSDA bytes. The comparison checks the named creation, write
and options release imports, the 38-byte message at 0x94440f and
db_options.rs line 3195 column 9 through 0x64c0f18. Directory prefixes
differ. This does not establish production source spelling or flags.

[optional.json](optional.json) and [optional.log](optional.log) preserve
the second comparison independently. Of the same 24 FDEs, 17 qualify,
zero are raw equal, seven have unequal extents. Raw agreement is
5,928/6,606 with 5,878/5,878 outside relocation fields, 72 named
imports and 392 LSDA bytes checked. These results replace the first
totals for this variant only. No additive or twin credit.

### Both serialization exits and the fallback

Use the two clean dependency directories from the first build.

```sh
python3 -B "$p/tags.py" work/abci25a work/abci25b >work/abci25-tags.log
cmp "$p/tags.log" work/abci25-tags.log
```

The separate [constructor probe](model.rs) gives the layout of
Result<(), rmp_serde::encode::Error> with these locked dependencies.
[tags.log](tags.log) retains full compiler function bytes and fields.
All three native consumers compare the first result word against
H+4 where H is 2^63, loaded at 0x3d49dc5, 0x3d48e4a or 0x3d49665.
In each case the second serializer call jumps back to the first
call's return site. Equality selects the serialized buffer. Otherwise
the partially filled buffer is released if its capacity is nonzero.
The three sites then subtract four from the saved sentinel and XOR
it with the first word. CMOVS uses this result only for words with
the sign bit set. All other words select four.

| First word | Compiler constructor | Native cleanup on this branch |
| --- | --- | --- |
| H | InvalidValueWrite | Call 0x3d57fc0 with the address of word three |
| H+1 | UnknownLength | No further release |
| H+2 | InvalidDataModel | No further release |
| H+3 | DepthLimitExceeded | No further release |
| 0 through H−1 | Syntax with String capacity | Release word two with size word one if nonzero |
| H+4 | Ok | Preserve serialized buffer |

The unsigned comparison of the derived value minus one with three
covers exactly 1, 2 and 3. Both InvalidMarkerWrite and InvalidDataWrite
constructors put the I/O payload at +16. Their +8 words are 0 and 1.
The consumer passes +16 without branching on that distinction at
0x3d49ee1, 0x3d48f60 and 0x3d49773. On return all error paths converge
on pointer one and length zero for the value argument to put. This
explains the empty fallback used in both link experiments. The exact
Rust names are inferred. The probe checks the compiler constructors
and a separate finish function against the native decision structure.
It neither decodes arbitrary malformed tags nor credits these small
functions as node windows. Fifteen one-bit controls change the success
sentinel, error branch, range bound, I/O destination and zero-length
join once per store. Still open are the source of each error, dynamic
I/O drop behavior and the complete inlining and placement of the store.
