# RE-001 #11387 / #3929: log4rs ownership of two map helpers

Component: foundation / dependency attribution. Target: Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Snapshot: `2e068446739e6ef1ffb577b2d4774b5cbfa41ed2`.
New files only in this packet; MIT for the independently authored replay.

## New observation

Two previously described payload-mapping helpers carry direct log4rs source
locations. The earlier `RE-015-node115-payload-constructor` packet describes
`0x4749d80` as “map Vec A” and `0x4749f70` as “map nested Vec”; this packet
adds dependency attribution, not another reconstruction of those helpers.
The earlier grow-family-panic-closure packet addresses their hash-call unwind
edges, not these source-location tuples.

| FDE start / length | Location argument instruction | Location object | Source coordinate |
| --- | --- | --- | --- |
| `0x4749d80` / 494 | `0x4749f3d` | `0x6495160` | log4rs/src/lib.rs:357:49 |
| `0x4749f70` / 494 | `0x474a12d` | `0x6495148` | log4rs/src/lib.rs:368:49 |

All addresses are ELF virtual addresses. Both location records have an
R_X86_64_RELATIVE relocation to the same 55-byte path,
`/home/ubuntu/hl/code_Mainnet/z_vendor/log4rs/src/lib.rs`. The static pointer
word is zero; interpreting that word without its relocation would lose the
source identity. Each call sequence supplies the string `no entry found for
key` in RDI, length 22 in ESI, and the location in RDX before an indirect call
through the same GOT slot and an `ud2`. `records.json` pins the exact tuples,
instruction bytes, call slot/destination and complete FDE body digests.
`panic-sites.objdump.txt` retains the raw focused disassembly.

This identifies log4rs source-path ownership of the missing-key branches,
which was absent from the earlier structural map. It supports attributing
these instantiations to log4rs rather than using their earlier RE-015 research
allocation as evidence of first-party constant ownership. The observed key
lookup and output-vector behavior alone would not establish that identity.

## Replay and controls

From repository root, with Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7:

```sh
python3 research/work-items/RE-001-i11387-w13n27-log4rs-map-ownership/replay.py
(cd research/work-items/RE-001-i11387-w13n27-log4rs-map-ownership && sha256sum -c MANIFEST.sha256)
```

No arguments, network, build cache, historical git objects or other packets
are needed. Only this packet and the exact target at
`artifacts/node/115/hl-node` are inputs. No captured executable runs. GNU
objdump 2.42 supplied the retained text; the replay independently checks the
instructions with Capstone. The complete target digest is checked before
parsing. The replay decodes actual `.eh_frame` FDEs and requires complete
linear decoding of each selected body; it does not infer sizes from next
function starts. There are no normalized operands or byte masks.

Positive checks cover both source tuples, their relocation addends, exact
path length, full body hashes and panic argument chains. Negative controls
reject a shifted pointer, a truncated path, individually corrupted length,
line and column, the sibling's location record, and a one-bit change at
every body byte. These are integrity/attribution controls, not runtime tests
of map behavior. The replay was also run from an isolated second absolute
root containing only this packet and a hard link to the immutable target;
its output matched the first replay. See `validation.log`.

## Limits and remaining task

This is a new static ownership observation, not a completed implementation
or a complete answer to dependency version/feature recovery. No public
log4rs source/archive was found inside the authorized checkout. Nothing
outside that checkout was read. The available tracing-core/anyhow sources
and known source-location results overlapped existing packets, so they were
not republished. No original Cargo feature set, unique release, absence of
private edits/forks, startup reachability, dynamic helper semantics or
whole-function source equivalence is established here. A vendor path can
survive private edits. No numerical reconstruction credit, registry update
or acceptance-gate change is requested.

Next question: compare these exact line/column tuples and their enclosing
source functions against an authorized locally supplied licensed log4rs
release, then test the feature-gated enclosing module and complete compiled
bodies. The source dependency and feature-selection portion of #11387
remains open until that evidence exists.

## Repository checks

`make doctor verify` passed before work. `make reproduce` passed after the
new evidence replay. Final `make verify` passed; `make catalogue-check`
failed with `Stale catalogue: research/catalogue/byte-coverage.json; run
make catalogue` (retained in `final-checks.log`). No shared catalogue was
changed under this packet-only assignment. The full unsharded test suite
was not run; the focused replay supplies this packet's static checks.
