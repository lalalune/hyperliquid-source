# RE-002 #11387 · Tokio signal array allocation and unwind

Transport and foundation, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 142139ee7033ff4d7ad74d18539909e218cfd7af. Static non-UI evidence only.

## Evidence

The [initializer](../tokio-signal-pair/README.md) left a 130 versus
139 byte Box collection mismatch. The same Tokio 1.53.1 rlib with the
same 16-unit ThinLTO consumer now yields the target extent by selecting
tikv-jemallocator 0.6.0. Its zero-length path preserves capacity,
multiplies by 32 and supplies flags zero for sized deallocation. The
system control calls free without those arguments. For nonempty excess
capacity both paths request length times 32, with different realloc symbols.

| ELF VA, end exclusive | Object equal | Fields | Placed equal | Exception bytes equal |
|---|---:|---:|---:|---:|
| 0x5ce1320..0x5ce13ab | 118/139 | 7 | 139/139 | 28/28 |
| 0x5cfc9c0..0x5cfca6c | 152/172 | 6 | 172/172 | 28/28 |
| 0x5cfc8f0..0x5cfc9b1 | 155/193 | 12 | 193/193 | 40/40 |

[Offline log](offline.log) includes the control and candidate, FDE checks,
complete section bytes, S+A-P fields, slot records, hashes and rejected
single-bit changes at endpoints, fields and exception data. No masks.
The previously compared initializer calls Box at 0x5cfcef1. Its landing
path at Box+114 calls Vec drop at +120. Both element cleanup sites
(+45 and +125 in Vec drop) name the same SignalInfo destructor. The
Once panic message and location line/column also agree. The size and
hash of each allocator destination agree with the [native link records](../../RE-002-node115-jemalloc-source-link/README.md)
for _rjem_realloc and _rjem_sdallocx. This joins the Rust calls to that
separate native comparison. The local default sys build does not prove
the native stats/profiling feature set.

## Reproduce

From the repository root with the prior packet's checked signal-hook-registry
archive and work/index/node-115-fde.tsv, run twice in fresh temporary trees.

```sh
d=research/work-items/RE-002-i11387-crate-version-table/tokio-signal-jemalloc
for n in 1 2; do
  python3 -B "$d/replay.py" work/shr11387.crate >work/jem-signal-$n.log || exit 1
  grep -E '^(placed equal|exception|object |target |LSDA |init LSDA)' work/jem-signal-$n.log >work/jem-signal-$n.summary
done
cmp work/jem-signal-1.summary work/jem-signal-2.summary
grep -E '^(placed equal|exception|object |target |LSDA |init LSDA)' "$d/offline.log" | cmp - work/jem-signal-1.summary
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The replay loads the prior packet definitions without its final driver.
It builds only the allocator package from the locked risk-spot-keyed-refresh
manifest and links it into a second signal consumer. Both lock hashes
appear in that order (allocator workspace, then hl-node) before the
temporary signal lock hash. Tool versions and Cargo features are in the log.
The two clean runs agreed on the summaries. Symbol suffixes may vary.
No probe or captured executable ran. Tokio and Mio retain MIT terms,
tikv wrappers MIT/Apache-2.0 and bundled jemalloc its upstream license.

## Limitations

Conditional placement, no original linker map or unique crate pin.
The inner Vec constructor at 0x5cfe910 remains 295 versus 558 bytes.
The panic and watch callees and full source path remain open here.
Keep existing intervals, especially node115-w20-unattributed-b-5cfc9c0,
with the actual Vec<SignalInfo> candidate as additional attribution.
No coverage or gate change. Next trace the two watch edges and error drop.
