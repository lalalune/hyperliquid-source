# RE-011 #3918 • EVM checkpoint rollback in node #115

Linux x86-64, ELF virtual addresses, exclusive ends. Target
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and retained evidence base `b7afab26968638c5f50e58fd5f8796fe725a398a`.
Worker part-evm-11. Does the SSTORE journal model preserve frame rollback
when there are no entries, an early stop, or a failing undo?

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, 21 passed in each profile, including two new tests.
  The submitted commit identifies the tested tree. Source hashes and versions
  are in [offline.log](offline.log). Base make doctor reported analysis ready
  and exact rebuild unavailable. Base make verify passed (39 imports, 9673 manifests).
- Proof of change: Previously `revert_to` had no frame metadata or tag-12
  representation. New `revert_checkpoint` applies depth, log and watermark
  updates before delegating to the journal cut and undo. A copied Rust mutant
  continuing past tag 12 makes five calls where three are expected and changes
  the storage result from [1; 4] to [0; 4]. Both new tests reject it.
  Inverting the actual JE in a private byte slice also fails the decoded check.
- Runtime logs: [offline.log](offline.log) contains selected instruction bytes,
  comparisons and controls. No captured code ran. Cargo timing and build noise
  are omitted. From the repository root run

```sh
make doctor
make verify
p=research/work-items/RE-011-node115-part-evm-11-proof
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The script runs Python 3.12.3, pyelftools 0.32 and Capstone 5.0.7 in x86-64
Intel mode, then cargo +1.95.0 test -j2 --offline --locked with
--manifest-path src/node115-sstore-journaled/Cargo.toml in debug and --release.
The verifier checks the fixture byte for byte. To regenerate it explicitly use
`python3 "$p/verify.py" --write`.

## Observations

The verifier reads three actual .eh_frame records sharing CIE 0x103d604,
checks their PC-relative starts and lengths and decodes from each start.
Within 0x296e2b0..0x297013f both 0x296eb7e and 0x296f08f call
0x29710e0..0x29712bc (476 bytes). The previous journal packet's 0x1e0
spacing includes four bytes beyond this FDE.

1. CMP/ADC at 0x2971109 decrements +0x118 with a zero floor. The store
   precedes the unsigned log-length comparison. The taken edge to 0x2971215
   writes the requested length at +0x10 and the cleanup loop rejoins at
   0x2971128. The unsigned JA skips the +0x40 write for a larger third word.
2. JAE at 0x2971141 returns through 0x2971203 for a second word at or above
   +0x28. Otherwise the length is cut before walking backwards by 0x58.
   CMP AL,12 at 0x29711a5 exits through that same epilogue on equality,
   before the spec comparison and indirect call. The cut stays in place.
3. The RIP load at 0x2971195 resolves through R_X86_64_RELATIVE at
   0x64e6d68 to 0x5be3400..0x5be3b49. Table 0x942248 maps 6 to the
   saturating decrement at account +0x68, 8 to a copy from record +0x38
   into slot +0x20..+0x40, and 9 to a lookup whose null edge at 0x5be357f
   bypasses the cold-byte write. The mixed storage test composes these
   established effects with the caller's ordering.

## Comparison and limits

The crate has no external dependencies. hl-node reexports it. Existing
dispatch, emulated, journaled, state_reads and undo_accounts tests cover the
other lib.rs paths. This extends the journaled and account undo packets
using the prior RE-011-journal-revert-write-115/cases-revert.tsv comparison.
Only its 1,800 matched rows for this caller are used. Input generation alone
uses re11_journal115.cases_for to recover marker positions independently of
the recorded call counts. The retained evaluator stubbed the applier.
Final lengths and depth are matched model fields, watermark is reconstructed
from the matched outcome class and two inputs, and apply/drop counts are
recorded events. The Rust fixture columns are initial logs, journal length,
depth, watermark, spec, stop index (length if absent), three checkpoint
words, final logs, journal length, depth, watermark and apply count.

There were 144 stops, 970 calls and 958 log drops. Non-marker entries become
nonce bumps solely to observe dispatch count. The separate storage test is
a static composition, without a fresh native end-to-end trace. Depth, logs,
watermark and marker names are inferred. Direct standalone marker undo is
a model no-op, with no native dispatcher claim. Adding a public enum variant
can affect exhaustive downstream matches. Native log allocation, vtables,
unwind, tag 10, and marker production remain open. Next trace the writer
of the marker to establish reachability. No compiler identity, normalization,
registerable byte window or gate change is claimed.

## Preserved input for earlier replays

The original [src/node115-sstore-journaled/lib.rs](lib.rs-before.txt) is preserved byte for byte for the
5 prior packet manifests that pinned it. Their SHA-256 values are unchanged.
The integration check uses this snapshot for the older comparisons and
the current Rust source for the new tests.
