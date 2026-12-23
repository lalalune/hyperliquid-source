# RE-009 #11359 · Reader position after an invalid restart key

Storage / ABCI. Linux x86-64 #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e137c90dba4601dff7bd89d230cea5944e20bc4e. Static ELF VAs.

## Evidence

container-key-visitors establishes three default visitors returning tag 6.
This packet follows the caller across those errors. offline.log records
the loader and decoder FDE hashes, relevant bytes and both dispatch tables'
selected signed entries. The loader sets depth 32 at 0x26a3897. A nonempty
outer map consumes one at 0x1b45093.

* The reader advances past the key marker and its count. Short counts
  exhaust input via 0x1b45f5d or 0x1b460f0 (empty ext8 via 0x1b460ff)
  with tag 1 before checking depth. All complete headers including
  zero counts spend one depth unit. Reaching zero selects 8 at 0x1b45eea.
* Map and sequence calls at 0x1b45291 and 0x1b456a8 test against 9.
  Error branches to 0x1b45f39 bypass the increment at 0x1b456fb.
  The extension call at 0x1b4580d restores depth at 0x1b45821 before
  testing the result via 0x1b451bd. Even its type byte remains unread.
* Errors converge at 0x1b45fd5. With no child the jump at 0x1b46009
  bypasses cleanup. With an owned child the drop and release precede
  the tag check at 0x1b46023. The error exit at 0x1b4607c skips the
  outer depth increment and returns via 0x1b45024. Thus the inferred
  remaining budgets on syntax failure are 30 for arrays/maps and 31
  for extensions. No key contents or subsequent value are required.

## Reproduce

Repository root, make fde-index populated, Python 3.12.3, Capstone 5.0.7,
rustc and Cargo 1.95.0. build.sh uses the ignored-scalars lock offline
and rustc --edition 2021 -O. Only the new probe runs.

~~~sh
p=research/work-items/RE-009-node115-i11359-a/container-key-cursor
for i in a b; do
  bash "$p/build.sh" "$i"
  python3 -B "$p/replay_cursor.py" work/i11359-cursor$i/map >work/cursor$i
  cmp work/cursor$i "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

## Implementation and comparison

probe.rs reuses the sibling exchange-identifiers visitor with u8 child.
A second IgnoredAny read observes a reserved marker, exhaustion or the
depth threshold of a nested array. At budget 32 a 30-wrapper suffix
fails after 80 or 90 and succeeds after d4. Consuming the suffix or
restoring the same depth for all three would change that result.
This observation does not imply the loader retries.

Both builds agree on 3,687 distinct budget/input pairs over 44 markers
including high-bit and maximum counts, every wide count cut, absent
contents, a prior skip (TS) and a prior child (TC). Synthetic budgets
2 and 3 isolate depth precedence. Tag totals are 387 data errors,
648 depth errors and 2,652 syntax errors. Logs give input/output hashes
and samples. Full traces remain under work/i11359-cursor{a,b}/cases.log.

## Limits

No new compiled windows, masks, registration or gate. No captured
execution or proof of child destruction, certificate checks, checkpoint
application or recorded roots. Next resolve the 0x18802e0 cleanup edge
after child success and later field failure.
