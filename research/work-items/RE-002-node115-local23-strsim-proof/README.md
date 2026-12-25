# RE-002 #3929 · Does the clap long-option error consume a strsim suggestion?

Component `vendored-crates`, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `2dcdda41af4ee4f4c55ef76c163a98081b025f36`.

**Finding.** On the successful formatting path through the call at
`0x1631f8d`, the suggestion suffix is unconditionally empty. Even though
the parser collects strings and calls a helper matching clap's
`did_you_mean_error`, the formatter takes its newline-only arm. This
resolves the consumer ABI for this edge. Previous packets supply the body
identities. The length flow across the two calls and selection of the
formatter arm are the additional evidence here.

## Observed chain

All addresses are ELF virtual addresses before load bias. The log includes
the raw instructions, FDE bounds and both hashes for each comparison.

* At `0x1631f3f` the parser calls `0x165b410`. This iterator reads
  pointer/length pairs at `0x165b4a0` and calls through R13 at
  `0x165b4aa`. Its load and the parser call at `0x1631f52` share
  `0x64dfca8`, an R_X86_64_RELATIVE slot for `0x16815e0` identified
  as from_utf8 by the [parser build](../RE-002-i3929-p01-clap-parser-help/README.md).
  Both compare a result tag with one. The parser branches away on equality.
* On fallthrough RDX and RCX come from stack offsets 0x138 and 0x140.
  The indirect call uses slot `0x64e1c80` with RELATIVE addend
  `0x1635940`. The [parser helper](../RE-002-node115-clap-parser-data-link/README.md)
  stores the pair together and references the two-dash format at `0x441ffd`.
  After usage and settings calls, it sets ECX to 1 and clears R8D before
  the direct call at `0x1635a05`. Neither settings outcome bypasses these writes.
* The [error constructor](../RE-002-node115-clap-error-methods-link/README.md)
  saves RCX and R8 at stack offsets 0x30 and 0x38 and retains R8 in R12.
  Assuming normal x86-64 SysV callee preservation, R12 remains zero up to
  `0x1673c6c`. The equal branch goes to `0x1673cb3`. On allocation success
  it stores one LF byte and length one. The skipped arm instead passes the
  saved pair to a placeholder-plus-LF format at `0x4328ff`. The enclosing
  format at `0x447d27` contains “Found argument”. This independently supports
  the interpretation of (1,0) as an empty string slice. The LF is only
  the suffix within the larger diagnostic.

## Build evidence and limits

The MIT source at `src/node115-db/vendor/strsim-0.11.1/src/lib.rs`
implements character-based Jaro matching and a Winkler adjustment above
0.7 for up to four prefix characters. That source belongs to the independent
tree. The [default clap build](../RE-002-node115-clap-default-errors-link/README.md)
locks strsim 0.8.0 and reproduces the iterator here. The parser build with
defaults off also references that iterator. Collecting UTF-8 strings therefore
cannot distinguish those feature choices. The empty suffix is consistent
with disabled suggestions. Neither version is established as a #115 runtime
dependency. No global absence, exact feature graph, or score computation is
inferred. A next discriminator would be a separate invalid-value path with
an observable scoring loop and a score-dependent candidate selection.

## Offline replay

From the repository root with Python 3.11+ and Capstone 5, tested on
macOS arm64 with Python 3.12.14, Capstone 5.0.7 and pyelftools 0.33.

```sh
p=research/work-items/RE-002-node115-local23-strsim-proof
python3 -B research/work-items/RE-002-node115-local23-strsim-proof/verify.py >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

The verifier reads archived compiler bodies in the four linked packets,
checks source and target hashes, decodes the four FDE ranges and recomputes
raw differences. The mask covers declared relocation fields plus two opcode
bytes per checked GOTTPOFF relaxation at four parser sites. All 18,048
unmasked bytes agree across 19,416 bytes. Selected calls and data references
are checked directly in the ELF. Remaining relocations, transitive helpers,
LSDA and whole-ELF equivalence are outside this test. No new build, target
execution, additional coverage or gate claim.

The in-memory corruption replaces XOR R8D,R8D with same-length OR R8D,R8D
after input validation. OR preserves the unknown low bits, so the proof
rejects a guaranteed newline-only result without relying on a hash failure.
