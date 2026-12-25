# RE-001 #3906 · Foundation · equal hardfork conditions on node #115

Worker new24-foundation-124. Base 00efe93c37332eb1bddaae5e4ee298a6e3a2415a.
Linux x86-64 artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
All coordinates are ELF VAs. Static reads only. Does the actual Rust builder
preserve the order of simultaneously activated forks?

## Finding and scope

The registered wave 6 probe already uses a strict comparison. The active
crate instead broke ties by name. The 17 calls below expose 15 incorrect
positions through ChainSpecBuilder::with_fork, build and forks_iter.
src/reth-ethereum-forks/src/lib.rs exports the hardforks/mod.rs definitions.
That module now retains other names, removes the old index entry, scans for
the first greater condition and inserts into both BTreeMap and Vec. Lookup
uses the name index. The constructor and boxed insertion share the rule.
The added unit test covers tied Block and Timestamp at zero and u64::MAX,
both TTD option cases, Never, replacement and changed activation. The local
UPSTREAM_CHANGES.md corrects the ordering claim. No new dependencies.
Both reth-chainspec and hl-node reference this std-only crate. Only the
former is built here as a consumer.

## Observations

verify.py checks pcrel start and size at .eh_frame record +8, decodes every
instruction in the listed extents with Capstone x86-64 Intel syntax and
checks selected edges. offline.log gives PCs, bytes, helper destinations,
decoded arguments, hashes and actual outputs.

* 0x4345366 calls via 0x64ea6f8. Seven predecessor calls through RELATIVE
  slots link eight pair functions. In normal return order the first 14
  direct calls to 0x5bd51a0 pass tag 2 and zero. Paris passes tag 0,
  +16..55 zero (+8 unspecified). Shanghai and the outer Cancun call at
  0x43453a2 pass tag 4 and zero. Names come from the insert LEAs and
  relocated pointer table. See RE-002-node115-dep-forks-reth-ethereum-forks-proof
  for the prior pair reconstruction.
* 0x5bd51c2 calls 0x5bcf360 (see RE-001-node115-reth-fork-retain).
  0x5bd51c7 selects receiver +24 before 0x5bd18f0. The insertion path
  searches separately via memcmp at 0x5bd547f and calls 0x5bd4ea0 on
  the vacant path. These support the name index interpretation in
  RE-002-i3929-zforks-behavior-emulation.
* Tags 0/1 map to rank 1 by subtracting two and selecting one on borrow.
  Tags 2/4/5 give ranks 0/2/3. Block exits for another tag or unsigned
  greater value at 0x5bd5270. Equal values advance R12 and skip 72 bytes.
  TTD skips blocks at 0x5bd52fc and advances on equal limb difference at
  0x5bd5363. Timestamp checks rank then payload with JA at 0x5bd53a8.
  The remaining rank loop uses JA at 0x5bd53e0. Exhaustion selects length.
  0x5bd555c scales the resulting index by 9 then 8. No name comparison
  participates in these loops.
* 0x43453d0 reaches the registered evm builder 0x5bccf90. 0x5bcd167
  reaches 0x5bcd9f0 through 0x64ec230. The Shanghai hit combines tag 4
  with unsigned timestamp >= threshold (RE-002-node115-i11388-b).
  Equality at zero is included in the source integration check.

## Inference and controls

Starting empty, these distinct keys have nondecreasing conditions. Each
therefore appends, including Frontier before Dao and Shanghai before Cancun.
schedule.rs sends decoded key/tag pairs to the real Rust crates with a
default genesis and synthetic chain ID 1. It checks every lookup, Paris,
withdrawals and blob gas. The order oracle uses the target names in call
order. Original source from git show misses 15/17 positions, current 0/17,
temporary Rust >= mutant 16/17. Corrupting the decoded GrayGlacier key to
Frontier yields exactly 16 rows with Frontier last among blocks. This is a
synthetic replacement input. Only source-built executables run.

For existing foundation window node115-zforks-w6-5bd51a0 the verifier
rehashes the archived independent Rust body and target and recomputes all
59 raw differences within the 18 archived relocation fields (72 bytes).
1,152 unmasked bytes agree. This credit belongs to
RE-002-i3929-zforks-byte-matches-wave6. No new compiled byte excerpts,
registration candidate, ABI, link, unwind or gate claim. The header maker
has no window starting at its entry in the reviewed catalogue. Complete
header reconstruction and full hl-node integration remain open. Next
compare the remaining genesis lookups against the active Rust header path.
The proof assumes stable fork names and normal returns, and does not
establish runtime activation or the initial contents of an arbitrary caller.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0.
verify.py invokes rustc --edition=2024 -Copt-level=3 -Coverflow-checks=yes
for both rlibs and the driver in isolated temporary directories. Requires
the base Git object. make doctor and make verify passed before edits.
Both cargo runs passed four tests each. Full suite is centralized.

```sh
set -e
P=research/work-items/RE-001-node115-new24-foundation-124-proof
mkdir -p work/f124
for c in reth-ethereum-forks reth-chainspec; do
  cargo +1.95.0 test -q --locked --offline -j2 --manifest-path src/$c/Cargo.toml --target-dir work/f124
done
python3 "$P/verify.py" >work/f124/replay.log
cmp "$P/offline.log" work/f124/replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
