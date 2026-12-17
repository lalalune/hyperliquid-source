# RE-010 #3919: post-placement filter unwind ownership

Component: exchange / modify-order relationship orchestration. Target: Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis revision: `7f8e5f20fa256fb0ef21f289b5d1e559870ab5ac`.
Independently authored MIT static evidence; no captured execution or emulation.

## Question and overlap

The existing `exchange-ownership-link-filter` and `exchange-ownership-link-merge`
packets explicitly exclude LSDA cleanup. This packet resolves their local
exceptional ownership boundary, including both handoffs to `0x58edb20`.
The existing group-links packet and RE-006 modify-cancel-replace work supply
caller context; their normal paths are not claimed as new. Catalogue exchange
scope and seed records were consulted; seeds contain no inferred addresses.
No source, previous packet, shared registry or acceptance gate is changed.
An unrelated untracked `exchange-ownership-event-slice` directory appeared
while working and was left untouched.

## Original observations

Coordinates below are ELF VAs, mapped through actual sections. Both complete
FDE extents are decoded and hashed; boundaries are unwind-described extents,
not a whole-program function census.

| Entry / half-open end | FDE | CIE | LSDA |
| --- | --- | --- | --- |
| `0x58f87f0..0x58f8d2e` | `0x138a44c` | `0x103d604` | `0x3d73a4` |
| `0x58edb20..0x58ee311` | `0x1389eb8` | `0x103d604` | `0x3d6e8c` |

Their complete call-site tables have 6 and 8 rows. Both use omitted LPStart
(function entry base), omitted type table, ULEB128 call-site encoding and
zero actions. All nonzero landing pads therefore describe cleanup, not catch
handlers. `observations.json` retains the raw LSDA headers/tables, every decoded
call and its return-PC-minus-one classification, 455 selected instruction bytes,
full-body hashes and every selected cleanup CFG path. No operands are masked.

| Throwing call in filter | Landing pad | Local cleanup before resume |
| --- | --- | --- |
| First predicate `0x58f8893` | `0x58f8ce2` | Restore descriptor/capacity; release ID vector if capacity nonzero; release secondary allocation if its signed count is positive |
| Predicate after first hole `0x58f88f1` | `0x58f8cc7` | Memmove unread suffix, then the same releases |
| Singleton merge `0x58f8969` | `0x58f8cf1` | Release original ID vector, then secondary allocation |
| Peer link `0x58f8c43` | `0x58f8cf1` | Same original-ID and secondary cleanup |
| Final filtered-vector merge `0x58f8c6e` | `0x58f8cc2` | Secondary allocation only; skips local ID-vector release |

At filter entry RCX is the consumed payload C. C+0x30 capacity and C+0x38
pointer are saved at stack+0x38/+0x30; C itself is saved at stack+0x40.
`0x58f8cf4..0x58f8d07` checks capacity !=0 and frees the saved pointer with
size capacity*8 and EDX=0. The common tail checks C+0x58 **signed greater
than zero**, then frees C+0x60 with size count*32 and EDX=0. Its signed test
must not be replaced by the ID vector's nonzero test. No payload length write
occurs in these cleanup blocks. The exception pointer is preserved in R13 and
passed to `_Unwind_Resume@plt` at `0x63f0a50`.

The after-hole landing pad resolves slot `0x64df568` through the actual
GLOB_DAT symbol to **memmove**. It passes destination P+8*RBX, source P+8*R12,
and R14 bytes. The decoded counter setup and decrements give R14=8*(L-R12)
at the predicate call, assuming valid native vector layout and normal prior
predicate returns. Thus the current unprocessed element is included in the
moved suffix. This is cleanup before deallocation, not rollback of successful
relationship updates, and the packet makes no restored-length claim.

The consumer's own LSDA sends initial/search failures to `0x58ee2c7`, growth
failure through `0x58ee2c5`, reciprocal-pass failures to `0x58ee2e8`, and its
bounds panic through `0x58ee2e6`. The first family reloads the incoming descriptor
saved at stack+8; the second uses saved incoming capacity at stack+0x50 and
pointer at stack+0x20. Both test capacity and pass pointer, capacity*8, EDX=0
to the common call `0x58ee303`, then resume the exception held in RBX.
All three retained deallocation call sites in the two functions resolve the
same RELATIVE slot `0x64df4a0` to `0x635de30`. Its deallocator role is inherited
from existing allocator evidence, not reconstructed here.

## Inference and limits

The exception tables and cleanup CFG establish complementary local ownership:
the original ID vector stays locally owned during the singleton handoff; its
final handoff transfers cleanup responsibility to the consumer. The singleton
allocation itself is cleaned by that same consumer when its covered calls
unwind. These are static call/cleanup contracts, not proof that any particular
callee throws, nor a whole-program absence-of-double-free claim. No rollback,
allocation-failure recovery, malformed-vector safety or exception-personality
implementation claim is made. Absent LSDA coverage is recorded distinctly from
an explicit zero landing pad and is not interpreted as a reachable normal return.
Calls in cleanup are opaque normal fallthroughs until the resume terminal;
exceptions from cleanup, allocator internals and abort behavior remain outside
scope. Paths enumerate conditional CFG alternatives, not runtime fixtures or
proof that all branch combinations are feasible for valid objects.

## Replay and validation

From any repository location, with paths adjusted only to locate the script:

```sh
python3 -B research/work-items/RE-010-i3919-exchange-ownership-filter-unwind/replay.py
```

The no-argument replay derives repository paths from `__file__`, authenticates
#115 and exactly compares retained observations. `--write` regenerates the JSON.
Python 3.12.3, Capstone 5.0.7; repository ELF/FDE and LSDA parsers are reused.
It validates 14 LSDA rows, 22 cleanup paths, 12 half-open boundary cases and
81 negative controls: 68 changed instruction anchors, 11 changed landing-pad
records, and two truncated raw tables. Anchor/landing controls bypass artifact
and snapshot hashes. Changed landing controls exercise decoded semantic rows;
they do not claim arbitrary raw-table mutation coverage. Every selected call
is classified from its decoded instruction and actual LSDA row.

`offline.log` retains successful no-argument output. `make -j2 doctor verify`
passes; verbose logs are in ignored `work/worker19/`. Exact rebuild readiness
remains false. Full suite/catalogue validation belongs to the coordinator.
No inventory/literal interpretation is involved, so `make reproduce` does not
apply. No Rust implementation, compiled comparison, normalized identity or
full-exchange completion is claimed. Next: bind the caller's cleanup of the
consumed payload to these exceptional exits and recover personality/allocator
closure before extending this local proof to end-to-end exception safety.

Pre-commit checks: replay also passed from `work/`, and all four packet manifest
entries passed `sha256sum -c`. The initial final `make -j2 doctor verify` verified
10,447 manifests / 75,504 entries. A subsequent global packet-check invocation
failed `Packet file digest mismatch: observations.json`; this packet's own four
hashes remained valid. That global invocation ignores its positional directory
argument, so it was not a scoped verification. The unrelated evidence was not
modified to suppress the failure. A subsequent full manifest audit using the
same parser/resolver/hash functions completed with no mismatches; the observed
failure was transient while other evidence was changing. Pre-commit fetch retries failed because
`.git/shallow.lock` exists; no lock was removed. The already-updated origin/main
tip `b05d9547d` and its changed paths were inspected without merge/rebase.
