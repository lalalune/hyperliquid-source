# RE-001 #3906 · Foundation · nonce list errors on #115

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on base `6990db6907c5f0c2f17abdb2401d9f75268feab0` with the source
hashes in offline.log. Independent Rust in src/node115-nonce-text/src/lib.rs
and tests/sequence.rs. The no_std library uses alloc and the locked local
node115-nonce-ring predicate. The std client remains a transport for the
original API. No dependencies changed.

## What survives a sequence failure?

The original decoder exposed only NotAdmitted for these inputs.
decode_nonce_text_detailed now projects the sequence error word, cursor,
position prefix end, cursor after the closing check and discarded error word.
The existing entry point maps back to the same Failure enum.

Observed linked VAs in the digest above, with selected instruction bytes in
offline.log. The verifier decodes seven .eh_frame records using their CIE
encoding, disassembles their entire extents and checks all 125 direct jumps
land at instruction starts in the respective bodies. This checks boundaries
and local targets, without establishing reachability of every block.

* 2923daf calls 1e29f50. The provider sets first at 1e2a00f, calls
  1dbe700 at 1e2a081 and takes the error branch before calling 1d772e0.
  The sequence reader skips bytes from mask 0x100002600, checks ] before
  first, then requires a comma on later items. The comma store at 1dbe7a7
  advances +0x28 before the second whitespace loop.
* 1dbe767 calls 1d75420. The latter takes cursor+1 capped at length
  (1d75431..1d75443) into RDX for 5c56920. On a valid Rust slice the
  overflow branch is unreachable. The position prefix can include a byte
  the parser has yet to consume.
* At 1e2a0bd the first payload goes into R15. Both capacity paths put the
  sentinel in R12. After 1e2a147 calls 1d77cf0, equality at 1e2a14f selects
  1e2a17a. A nonzero secondary result takes the drop path through 1e2a185.
  Both paths select R15 at 1e2a19a for decoration at 1e2a1c2.

Inferred composition under the provider packet's ordinary-flow, preserved
cursor, valid storage and successful allocation premises. Here c is the
sequence failure cursor, relative to the supplied slice.

| Sequence branch | Store VA | Primary | Peek end | After close | Discarded |
|---|---|---:|---|---|---:|
| EOF before item or separator | 1dbe756 | 2 | c | c | 2 |
| EOF after comma | 1dbe7e0 | 5 | c | c | 2 |
| Missing comma | 1dbe809 | 7 | c+1 | c | 22 |
| Closing bracket after comma | 1dbe817 | 21 | c+1 | c+1 | none |

The closing helper sees EOF, a non-comma mismatch or ] on these paths.
Its own comma branch cannot run here. In particular [2,1,] consumes the
closing bracket and retains code 21 before ordering can run. Adjacent
decimal point and exponent bytes route into 1d75ea0's numeric branches
and a digit following zero belongs to the integer reader. Those failures
have no sequence observation.

## Replay from the repository root

Use Python 3.12 with pyelftools and Capstone 5.0.7, Linux AMD64 and Rust 1.95.0.
Only the independent Rust tests and client run. The ELF is read as data.

```sh
make doctor
make verify
P=research/work-items/RE-001-node115-part-foundation-03-proof
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -u "$P/verify.py" >work/replay03.log
cmp "$P/offline.log" work/replay03.log
```

The script runs locked offline release Cargo test and build with two jobs,
the crate's release profile and work/foundation03 output. Six tests pass,
including two new tests with 512 byte substitutions and 11 explicit cases.
The mutation changes the actual 1dbe817 immediate to 7 in memory and fails
the same instruction check. The unchanged client's stdout agrees exactly
with all 71,175 prior RE-001-node115-nonce-text-rust frozen rows.
Those rows check compatibility only. The new assertions derive from the
static branch table above, without a runtime differential against the ELF.

Credit RE-001-node115-nonce-text-provider for the numeric and provider proof,
RE-002-node115-json-read-positions-link for position helper identification,
and prior catalogue comparisons for both assigned FDEs. No new byte window,
normalization, two-build identity, relocation closure or gate requested.
No native ABI, line/column, error allocation, unwind or numeric diagnostics
claim. Next question is the error-position contract on leading-zero rejection.
