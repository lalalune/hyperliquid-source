# RE-002 / #11388 — Callers and build evidence for 66 private-fork frames

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Components are transport dependencies and EVM RPC. Reference revision
`dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. All new analysis is MIT.
The question is which of the 64 Hyper frames, TLS poll and fee-history poll
in the [previous audit](../RE-002-i3929-zforks-closure-and-license-audit/zforks_audit.json)
can be paired with a caller and a complete compiled body.

## Findings

[The address index](index.tsv) gives all 66 half-open ELF VA starts, byte
counts, incoming instruction sites and the registry comparison or reason for
rejection. [The raw measurements](frames.json) give complete FDE hashes, every
cited Location operand, incoming instruction bytes, RELATIVE slots, comparison
offsets and detailed TLS and RPC data. The denominator is the 298,751 bytes
of this original list. No new window or progress gate is requested.

| Original 64 Hyper frames | Count | Meaning |
| --- | ---: | --- |
| Already compared | 22 | 50,957 bytes, 45,915 equal raw. All 45,835 bytes outside existing object relocation masks agree. |
| Same Location set, different extent | 10 | No aligned comparison. The index names the closest registered source and length. |
| Same Location set and extent, fixed bytes differ | 1 | The 7,017-byte Checkout at 0x1604e40 disagrees with the object registered for 0x1721bf0 in 3,037 fixed bytes. The first difference outside the recorded fields is at +356. |
| No registered sibling with identical Location set | 31 | The existing registry cannot provide a candidate by this criterion. See the independent object screen below. |

The 22 qualified bodies predate this work. The registry still lacks 42 Hyper
bodies (237,565 bytes), the TLS and RPC bodies (10,229 bytes), or 247,794 bytes
in this cohort. A Location set means distinct file, line and column tuples in
the same fork. Equal sets are leads only. Neither missing nor shifted sites
prove that the public source is wrong.

The caller scan found 116 direct calls, three direct jumps, six calls through
RELATIVE slots and nine table-address loads. Eleven dynamic relocations contain
the actual entry addresses. The nine table-address loads are constructor
references, not calls. The candidates come from .text E8/E9 rel32, RIP-relative
8D/8B and FF 15/25 disp32 encodings. Each candidate was confirmed by linear
decode from the containing FDE and by the resolved operand. No candidate was
rejected. Other instruction forms, unindexed code, dispatch through arbitrary
registers and reachability are outside this scan. The unwind index was checked
against the actual pcrel/sdata4 .eh_frame ranges. All 66 bodies decoded to
their exact FDE ends. In 61 of them 2,681 LSDA call-site rows had valid range
and landing boundaries. FDEs need not be whole Rust functions.

## Two outstanding polls

| Evidence | TLS | Fee history |
| --- | --- | --- |
| Complete extent | 0x294f520..0x294fdc8 | 0x2a1fd20..0x2a21c6d |
| Bytes and instructions | 2,216 and 475 | 8,013 and 1,508 |
| Constructor LEA | 0x294f43f in 0x294f1a0 | 0x2d0c7cb in 0x2d0bee0 |
| Table base, allocation size, alignment | 0x6440d68, 296, 8 | 0x6445590, 760, 8 |
| RELATIVE drop, poll slots | 0x6440d68, 0x6440d80 | 0x6445590, 0x64455a8 |
| Direct, slot, remaining indirect transfers | 18, 28, 5 | 28, 59, 5 |
| LSDA VA, rows, transfers in landing ranges | 0x243d48, 24, 27 | 0x250758, 43, 48 |
| Distinct direct or slot FDE starts with full registry rows | 20/20 | 34/35 |

The last row counts exact registry extents alone. It excludes external imports,
PLT thunks and register-indirect transfers. It does not verify that matching
callee bodies are called from a corresponding candidate poll. See the
`operands`, `call_site_table`, `anchors` and `jump_tables` fields. Every
intra-FDE immediate branch lands on a decoded boundary. The three computed
dispatches per poll have 5/4/5 and 4/4/4 selected signed offsets respectively.
All 26 entries land at instruction boundaries. These domains assume valid
compiler states, with no claim about other byte values.

**TLS.** The normal constructor loads 0x6446298 at 0x294f3dd, puts it at
stack +0x88 next to the 3,744-byte allocation pointer at +0x80 and copies
296 bytes starting at +0x58. The resulting pair at future +0x28/+0x30 is
saved at +0x40/+0x48. Along that path the indirect poll at 0x294f574
selects table +24 → 0x2a64e20 and the optional drop at 0x294f638 selects
table +0 → 0x2aa31b0. Their LSDA pads are 0x294fcf0 and 0x294fc9d.
The inner poll itself directly calls 0x2b11c60 five times. The seven dynamic
imports in the outer poll resolve to four close and three SSL_CTX_free sites.
This is a static path inference, conditioned on the saved pair remaining
unchanged. The [archived patched constructor](../RE-002-tls-override-call/records.json)
has a 2,081-byte poll candidate. The existing 0x16d82c0 poll object is 2,065
bytes. Neither can be compared as a 2,216-byte body.

**Fee history.** At 0x2a206eb R15 receives the value of slot 0x64df4a0,
which resolves to 0x635de30. The loop through 0x2a2071b calls that register
with a length shifted left four bits after skipping zero lengths. At 0x2a21356
the call depends on the runtime table at [r12+0x20], with pad 0x2a218c2.
The [tested hardfork type](../RE-011-node115-fee-history-base-fee-params/README.md)
uses table 0x64be970, whose +0x20 slot resolves to 0x5bd44c0. This is not
a universal target. The single direct or slot FDE without a registered full
window is the receipt clone at 0x234ae90, called at 0x2a20d44 with landing
pad 0x2a218e8. Its [two independent candidates](../RE-011-i3922-evm-rpc-rebuild-receipt-clone/README.md)
span 334 and 357 bytes versus 354 in #115. The [nine poll builds](../RE-002-i11388-fee-history-drop-inlining/records.json)
range from 6,723 to 9,246 bytes and none spans 8,013. These earlier
measurements were inspected, without repeating their builds.

## Independent object comparisons

[probe.tsv](probe.tsv) reports the compiled candidate for each of the 59
non-connector Hyper addresses. [probe.json](probe.json) includes object
hashes, source function names, complete lengths, body hashes, Location
relocation offsets and candidate indices. This is an independent build of the
[existing Hyper harness](../RE-002-i3929-hyper-fork-tracing-log-census/harness)
and the public Hyper 0.14.16 source from its checksum-verified crate archive
(MIT). The stock and override columns refer to the consumer crate before and
after applying the [existing override experiment](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch).
The hyper column refers to the unmodified-source dependency compiled separately.
None of these objects is built from the companion replacement crate.

The stock and override objects each supply 64 STT_FUNC bodies with an object
PC32 reference to a Hyper Location. The dependency supplies 58. The selector
retains shared exact file, line and column tuples, ranks by intersection
over union of distinct tuples, and breaks ties by absolute size difference.
The indices refer to the per-object candidate order in probe.json. A partial
intersection can reflect inlining or a different caller. The comparison checks
every shared-location candidate for equal length, including lower-ranked ones.
It found none, so it applied no normalization or aligned byte credit.

Of 37 open non-connector frames, 10 have at least one candidate with the same
Location set but different length. The other 27 share a location yet have a
different set and extent. In particular, the three h2 PipeToSendStream polls
at 0x14e4320, 0x175e530 and 0x2a1bda0 span 2,309, 2,324 and 2,309 bytes.
Both consumer builds give 2,549. The Hyper dependency's ping body is 3,781
versus 4,439 at 0x2e83070. Changing the client patch adds a shared tuple for
six addresses including the open 0x2afc480, but supplies no new body of the
right length. The 22 already-qualified addresses are included as controls.
Their failure in this configuration demonstrates why an extent mismatch cannot
establish a source change.

For the five connectors, the [companion comparison](../RE-002-i11388-pair23-A-hyper-connector/records.json)
supplies a 10,227-byte candidate for 0x159d600 and 0x2a64e20 (5,303 and
5,380), and a 4,342-byte poll candidate for 0x15aeae0, 0x16f6f90 and
0x2b11c60 (3,820, 3,878 and 3,820). Each target hash and extent was
cross-checked against frames.json. The three direct parent FDEs of those
small polls are 0x159d600, 0x17457f0 and 0x2a64e20 respectively.

## Reproduction

Run from the repository root on a clean copy of the stated revision with
this packet, a populated Cargo cache, the Linux x86-64 standard library,
Capstone 5.0.7 and pyelftools 0.33. The author used macOS arm64, Python
3.12.14, rustc 1.95.0 and Cargo 1.95.0. [offline.log](offline.log) has the
run results. All execution is offline. The node and the probe were never run.

```sh
p=research/work-items/RE-002-i11388-pair23-B-fork-callers
make fde-index
python3 -B "$p/audit.py"
bash "$p/probe.sh" work/i11388-fork-compilation
python3 -B "$p/probe.py" work/i11388-fork-compilation
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two Python programs compare fresh records with the packet by default.
Their optional --write flag replaces only their own measurements. The registry
reader streams one shard at a time, checks every overlap with a Location FDE
of these three forks and requires single exact extents. This is independent
of the all-fork audit. The latter must still be run after integration. The
registry is a live input, so later additions or different reference tools
can make exact replay fail. Object hashes also depend on build paths and
the compiler.

[probe.sh](probe.sh) consolidates the startup and compiler commands.
[probe.lock](probe.lock) is the offline lock derived from the existing harness
with local Hyper, stream enabled and the jemalloc dependency removed. The
compiler runs twice per selected object with a shared dependency cache. A
used function pointer retains the client and server paths in the consumer.
The library-only build omits Hyper's independent cdylib and staticlib
products. The manifest retains its ThinLTO dependency profile but the selected
units use explicit rlib output, one codegen unit, opt-level 3, overflow
checks, no linker-plugin LTO, and no final LTO. This tests inlining and
extent limits under that configuration only. The two builds were compared
using cmp before retaining the object hashes. Separately replayed preparation
produced byte-identical source entries, manifests and lockfile. The consolidated
script itself was syntax-checked. The original run built the patched consumer
first, reversed the patch, and built the stock consumer and dependency.

The ten audit controls reject a short body, shifted start, fixed-byte mutation,
missing mask, duplicate mask, a same-size but different poll, one mid-instruction
jump target per poll and two altered RIP displacements. The scope excludes
private crate closure, panic-free frames, all indirect paths, LSDA action-chain
identity, whole-program linkage and runtime equivalence. Next compare the
three h2 polls with the caller-specific stream and body type and keep the
full 2,309/2,324-byte extents separate.
