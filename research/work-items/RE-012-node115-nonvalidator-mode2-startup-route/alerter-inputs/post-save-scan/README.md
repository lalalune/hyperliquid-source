# RE-012 #3927 — Which indices survive the two monitor scans?

Node-runtime, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base a48b6a360802718c636c1e94511d371eaa6811bb. The separate
518f6c12ca0d3efde2f9d6fb3b9476f824275f43 stopped at the active writer
join. This packet follows that join and locates the independent last
index store. Static evidence only. All addresses are ELF VAs.

## Evidence

| Consumer | Input order and stopping rule |
| --- | --- |
| Startup | 5a69fe9 tests empty. 5a69fef loads slot count minus one for last. |
| Active search | The first successfully loaded matching hash at or above active ends this search, including on denial or save failure. |
| Subsequent diagnostic scan | A new collection is traversed from slot zero through exhaustion, including repeated and below-active indices if present. |

See the parent for the startup allocation, ../active-match for the
loader fields and RE-001-node115-time-lock-files for 5961a30 preserving
accepted order. No numeric sorting or stable listing between calls is
assumed. For example, with accepted slots [9, 3, 8], active 7 and all
three hashes matching, startup would take 8. The active search selects
9. Success sets active to 9 and failure leaves 7. If the new listing
is identical, both paths load 9, 3 and 8 in the diagnostic scan.

### Active search and publication

5a38194 supplies the vector. 5a37a47 handles empty, 5a37a67 zeros
the offset and 5a37a70 advances eight bytes until 5a37a77. The unsigned
floor branch 5a37a8e, loader error via 5a37c46 and hash mismatch via
5a37cb9 advance. Equality at 5a37cb3 reaches 5a381d7. Across both
verification arms the only exits checked in trace.log are 5a3832a
(selected index saved) and 5a369dc (diagnostic). Neither retries
another slot.

After the call at 5a387e5, 5a38802 tests the full R12 return. Zero
takes 5a38808 to 5a38a1e, stores through the saved input+8 pointer at
5a38a4e and jumps at 5a38a51. Nonzero reports the error and goes by
5a38935 or 5a38946. All three branches target 5a36a9a, also reached
after denial. This assumes normal diagnostic and cleanup returns.

### Fresh scan

5a36ad6 requests the directory again. On the listing path 5a36c14
supplies the .json suffix and 5a36c70 calls 5961a30 again. The pointer
replaces the former floor at rsp+30 and the count goes to rsp+448
(hex offsets). 5a36cc8 skips empty output. R12 holds count times eight,
RBP starts at zero and 5a36d02 loads the indexed word into R13. The
directory/index.json format at 439f00 precedes the loader at 5a36d91.
There is no active floor, hash comparison or deadline here.

* Tag 2 at rsp+2ed falls through 5a36da0 and submits a load error at
  5a36dfd. The saved byte bound is restored at 5a36e39.
* For decoded booleans q (quorum, +2ed) and s (social, +2ec),
  5a36e50..5a36e61 tests `(q == s) & (q ^ 1)`. Only (0,0) falls
  through to the message at 43f63f and call at 5a36ea1. Both error
  calls pass R13 as the index and rsp+80 as the collection.
* All outcomes reach 5a36ed0. Both 5a36ed8 and 5a36eeb return to
  5a36cf0. After adding eight, 5a36cfc uses the flags
  from 5a36cf4 to exit on equality. A nonempty error collection at
  5a36f09 takes 5a38adc for the format at 44cc5b. The ordinary tail
  requests 600 seconds at 5a3783e through clock_nanosleep at 5a37890,
  with a completed wait returning via 5a37860 to 5a35fa0.

### What updates last?

The earlier staging loop loads input+0 at 5a360c0 and saturates the
increment at u64::MAX. 5a360d5 skips above the returned bound. For a
candidate that reaches the per-index save at 5a36408, helper 50dee20
has a path through the same writer slot 64e09e8 at 50df02b. The caller
tests the helper result. Zero stores the current index through input+0
at 5a36430. 5a364fe exits at the inclusive bound, otherwise 5a36504
takes the successor prepared by CMP/ADC at 5a360f0 and 5a3650a loops.
Nonzero takes 5a37e53 (format 4442a3). All cleanup paths go directly
to 5a36630, retaining any earlier successes. Neither the active store
nor the diagnostic scan replaces last with the final listed index.

## Reproduce

From the repository root after make index fde-index. offline.log
records the refreshed base and versions. Before adding the packet the
same Cargo command on the initial base passed all seven tests (see
before.log, filtered results). These are regression checks only.
The new comparison uses Capstone 4.0.2 and checks 25 sets of reachable
stops across direct conditional branches, treating calls as returning.
The sets overapproximate paths without solving flag dependencies.
trace.log retains 11 rejected single-instruction changes decoded in
memory, a restored pass and 155 instruction records checked against
GNU objdump without masks. FDEs supply decode coordinates only.

```bash
set -eo pipefail
p=research/work-items/RE-012-node115-nonvalidator-mode2-startup-route/alerter-inputs/post-save-scan
elf=artifacts/node/115/hl-node
w=work/scan7
mkdir -p "$w"
echo 'RE-012 #3927 Linux x86-64 #115'
git rev-parse HEAD
sha256sum "$elf"
python3 --version
objdump --version | head -1
readelf --version | head -1
grep -E '^0x(5a35f50|5a69e60|50dee20|5961a30|50dcaa0)' work/index/node-115-fde.tsv
readelf -SW "$elf" | grep ' \.text '
readelf -Wr "$elf" | grep -E '^00000000064(b87f8|b8908|b8800|e09d0|e1208|e11e8|e09e8|e1378|e1450|e1440) '
python3 -B "$p/trace.py" > "$w/trace"
diff -u "$p/trace.log" "$w/trace"
for r in 5a35f50:5a39623 5a69e60:5a6a635 50dee20:50df104; do
    objdump -d -Mintel -w --start-address=0x${r%:*} --stop-address=0x${r#*:} "$elf"
done > "$w/dump"
awk -F '\t' '/^ [0-9a-f]+:/ {gsub(/[ :]/,"",$1); gsub(/ /,"",$2); print $1,$2}' "$w/dump" > "$w/gnu"
awk 'NR==FNR {raw[$1]=$2; next} /^[0-9a-f]+ [0-9a-f]+ / {if (raw[$1]!=$2) exit 1; n++} END {print n,"GNU byte comparisons"; if (!n) exit 1}' "$w/gnu" "$w/trace"
cargo +stable --version
rustc +stable --version
cargo +stable test --locked --offline --manifest-path src/node-runtime/Cargo.toml --target-dir work/release7/target --test time_lock_quorum --test time_lock_request --test time_lock_deadline -- --test-threads=1 > "$w/after" 2>&1
grep -E '^test ' "$w/after"
```

No captured execution, Rust changes, compiled equivalence or progress
credit. Helper internals, actual filesystem effects, provider order
and durability remain open. Next resolve whether 4ddb030 replaces a
previous diagnostic for the same index.
