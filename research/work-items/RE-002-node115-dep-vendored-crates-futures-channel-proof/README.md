# RE-002 #3929 · futures-channel bounded sender clone on Linux x86-64 #115

Static target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial staged analysis at `bba22bb63cb4b1e39516eee1911ce640fd55de4a`. Packet only. Zero new
registered bytes. The four existing wave 3 windows have different native
integration despite matching the same relocation-masked source body.

## Observations

`RE-002-build-provenance/provenance-115.json` records three directory
occurrences with no version. `RE-002-node115-vendor-inventory/inventory.json`
lists three source files without a version. Its source-coordinate results
have no futures-channel comparison. Following ELF RELATIVE addends into those
paths gives 43 mpsc/mod, 10 mpsc/queue and 3 oneshot location records.
All 14 distinct line/column pairs start at expected source tokens in public
0.3.31. Public 0.3.32 misses all 11 mod.rs probes, including the bounded
panic and subtraction now on lines 947 and 1416. This distinguishes those
unmodified releases under ordinary Rust location reporting. Other versions,
source edits elsewhere and local forks remain possible.

| Caller FDE | Direct call | Clone FDE | Cleanup | First list free size |
|---|---|---|---|---|
| 15cd520 | 15cdd71 | 15e8cd0 | 15c2db0 | 8 |
| 173be30 | 173c842 | 1715720 | 15c2db0 | 8 |
| 2b73c20 | 2b74643 | 2a1a100 | 15c2db0 | 8 |
| 2e73760 | 2e73789 | 2e69a50 | 2e6f210 | 48 |

Addresses are hex. Focused E8 references were decoded from the containing
FDE starts. The verifier follows .eh_frame_hdr to .eh_frame and checks the
PC-relative range and instruction boundaries. Each caller branches past
the call on a byte equal to 2 and otherwise reads a 16-byte result prefix
and byte +16. This fits the optional sender's absent variant and parked
flag. The clone loads count at +0x40, guards capacity using +0x30, retries
locked cmpxchg at +67 via the edge +73 to +32, increments the Arc count
and requests 48 bytes. On cleanup it decrements the Arc count before the
conditional slow drop. These are local CFG checks, without whole-program
reachability or LSDA interpretation.

`RE-002-node115-zforks-wave3-byte-matches` supplies the post-ThinLTO
bodies and records. Each 262-byte FDE agrees in 214 unmasked bytes.
`offline.txt` gives all raw differing offsets and resolved addresses in
field order. The only masks are four bytes each at decimal offsets
92,164,171,182,198,207,213,220,226,244,252,258. In order these reference
allocation, panic message, 911:17, panic, allocation error, 1321:9,
subtraction overflow, 916:24, addition overflow, slow drop, unwind PLT
and cleanup panic. Helper names follow catalogue matches. GOT entries
are followed via RELATIVE relocations and the PLT slot names _Unwind_Resume.
The negative control redirects field 171 to the valid 916:24 record,
preserving every unmasked byte. Location validation rejects it.

The slow drops walk the first list from +0x18. The 275-byte helper follows
a link at zero. The 337-byte helper reads +0x28 and conditionally calls
0x2e69210 on +8 before freeing. Both use 0x635de30 (catalogued sdallocx)
with the distinct sizes above. This supports two queue node layouts.
Concrete payload types, the nested destructor's identity, indirect callers,
and correspondence of every helper to a particular source monomorphization
remain open. No unique private behavior or exact node build graph follows.

## Evidence

Run from repo root with Python 3.12, Capstone 5.0.7 and pyelftools.
The first verification needs only the checkout. For the second, populate
work/fc with the three pinned public archives if absent. The verifier checks
SHA-256 before extraction. All source inputs are MIT OR Apache-2.0.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-futures-channel-proof
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
mkdir -p work/fc
for n in futures-channel-0.3.31 futures-channel-0.3.32 futures-core-0.3.31; do
  test -f "work/fc/$n.crate" || curl -fsS "https://static.crates.io/crates/${n%-*}/$n.crate" -o "work/fc/$n.crate"
done
python3 "$p/verify.py" work/fc >work/fc/replay.txt
diff -u "$p/offline.txt" work/fc/replay.txt
```

Wave 3's w3_net_async lock pins channel 0.3.31 and core 0.3.34,
with rustc 1.95.0, opt 3, checked overflow, ThinLTO and tikv-jemallocator
0.6.0 in its harness. The separate offline probe uses core 0.3.31,
std+alloc, checked overflow, opt 3 and no LTO. It appends a private-type
wrapper in scratch to instantiate Clone with u64. The public Sender wrapper
also includes the optional-state test. The inner probe produces 277 bytes,
with three branch displacement differences through byte 78 and a longer
branch at +79 followed later by allocator shim code. This is a negative
full-body result and provides no additional coverage. No target execution.
