# RE-015 #3909 • Locus delimiter and error precedence

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base 3f74abfcfdd2a19a2459bba54060124519884006.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, binutils,
Python 3.12 and Capstone 5 run at the packet revision

```sh
p=research/work-items/RE-015-chain-codec-115/locus-finish
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records tool versions, lock, source and build hashes, FDE
ranges and raw static instructions at ELF VAs. In the callers starting
0x1f7e100 and 0x4112920 the four calls at 0x1f7fda9, 0x1f7f22b,
0x4114529 and 0x4113a28 follow a conditional checked increment at
reader +73 (disabled by +72). Result tag 2 selects the original
error at stack +0x340 and drops any new delimiter error. Other tags
branch to 0x1f7fe19 or 0x41145a0 where a nonzero delimiter error
instead drops the successful value. The calls at 0x1f804b6 and
0x4114c95 repair zero line (+24) using the consumed cursor. Syntax
helpers clamp cursor plus one to length before determining location.

Full map scans at 0x1d77b70 and 0x3ef34a0 stop on comma with code 21.
Sequence scans at 0x1d77cf0 and 0x3ef3560 advance over comma and
whitespace, selecting 21 only on a following bracket and 22 otherwise.
Both consume a direct close. Initial EOF gives 3 for map and 2 for
sequence. These are observations. Error names and typed results are
inferred projections of the control flow.

## Implementation and comparison

Previously the Rust projections ended before this check. Independent
MIT finish_locus in src/node115-chain-name-codec/src/locus.rs now
handles both paths. check.sh replays earlier reader and visitor tests
and compares two optimized builds. The static oracle extracts branch
constants from each scan and applies the observed caller precedence.
37,008 comparisons (4 sites × 3 prefixes × 257 tails × 3 prior
states × 4 budgets) matched. Five output mutations failed as expected.
The Rust tests also exclude invalid offsets and checked increment traps.
No captured execution, new compiled window, normalization or gate.
The two earlier visitor bodies replay raw equal. Allocator, drop,
relocation and full field behavior remain open. Next connect actual
chain read failures to this epilogue and test combined reader state.
