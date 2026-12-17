# RE-002 #3929 · Mio at the Linux x86-64 #115 event loop

Target SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `b4817022ae0737c414368847ad8a44fc441a6828`. All instruction and
data addresses below are ELF VAs. Can the event loop distinguish the Mio
releases used by the reconstruction builds?

## Observations

The [vendor inventory](../RE-002-node115-vendor-inventory/inventory.json)
has only src/event/events.rs for mio. [Build provenance](../RE-002-build-provenance/provenance-115.json)
counts one z_vendor/mio occurrence at file offset 0x44fb37. Both leave the
version empty. The authenticated bytes agree, with no z_forks/mio/ spelling.
The [builder link](../RE-002-node115-tokio-builder-link/README.md) already
checked Mio 1.2.5's Location and linked the 729-byte Driver::turn window.
Its registered hash matches the fresh extraction. The seed catalogue is
empty. FDE 0x13d3d58 (index 122622) decodes to [0x5ceed20,0x5ceeff9).
The verifier checks full linear decoding and all jump destinations inside
that interval. The [log](offline.log) retains selected instructions and
both readiness ranges in full.

* 0x5ceedfc calls through GLOB_DAT 0x64eb060 (epoll_wait). After the signed
  error and zero-count paths branch away, the loop reads a packed 12-byte
  record, token at +4. Tokens 0 and 1 bypass flag conversion. Otherwise
  EAX receives the first dword. The computed RSI is merged into the CAS
  update at token+16 before the wake call. This agrees with the
  [poll description](../RE-005-node115-timeout-pair-writers/README.md).
* The exhausted-index edge at 0x5ceee2a tests R15 against all ones.
  Fallthrough from 0x5ceeef4 loads Location 0x64c64e0 and calls through
  0x64df520. RELATIVE addends resolve respectively to path 0x44fb1a
  (length 61, line 212, column 9) and helper 0x1681da0, which references
  “attempt to add with overflow”. All six archives have the unconditionally
  incremented Iter::next position at that coordinate, including after get
  returns None. This is consistent with checked addition. No overflow
  reachability claim follows from this cold edge.
* New comparison covers [0x5ceee4e,0x5ceee9e) and [0x5ceeeea,0x5ceeef0).
  A bounded Python interpretation of decoded integer operands and ZF
  branches starts with the flags in EAX and stops at the RSI merge input.
  Every decoded instruction is visited across the table. No target code
  runs. The inputs exhaust subsets of 0x201f, each with extra bits 0,
  0x20, 0x80000000 or 0xffffdfe0. The full-width equality at 0x5ceee79
  matters even for bits outside the six masks.

| Output bit | Input condition for flags f |
|---|---|
| 1 readable | IN or PRI |
| 2 writable | OUT |
| 4 read closed | HUP or both IN and RDHUP |
| 8 write closed | HUP, both OUT and ERR, or f exactly ERR |
| 16 priority | PRI |
| 32 error | ERR |

Thus ERR alone gives 0x28, ERR plus IN gives 0x21 and ERR plus 0x20 gives
0x20. Flipping 0x5ceee7b from 8 to 9 in a private bytearray after digest
validation changes precisely inputs 8 and 9 to 0x20 and 0x29. All builds
reject that damaged table.

## Source comparison and limits

Mio 1.0.2, 1.0.4, 1.2.0, 1.2.4, 1.2.5 and 1.2.6 each agree on 256/256
inputs. The verifier reads SHA-256 pins from the repository Cargo.lock
paths in LOCKS, including Wave 2 w2b for Tokio 1.45.1 and libc 0.2.191.
These are comparison inputs. The captured lock, local patches and feature
set remain unknown. No private variant is required by these observations.
The [socket comparisons](../RE-002-node115-rust-mio-sockets-bindings/roots.tsv)
have different candidate sets per body. This result cannot distinguish
even the two listed listener candidates. A next discriminator would be a
caller of a selector operation whose public implementation differs across
those releases.

The probe compiles each public Mio crate directly with os-poll, os-ext
and net. An initial os-poll-only 1.0.2 build failed its dead_code lint.
The final probe adds the local dependency search path to resolve libc
instead of the sysroot metadata. It uses Tokio's extracted from_mio method
and six constant values in a minimal Ready wrapper with bitwise OR.
Linux Event representation is checked before casting a synthetic libc
record. Only these source-built probes execute. Upstream archives retain
their licenses and remain under ignored work/. This tests the flag mapping,
without rebuilding full Tokio, reproducing ThinLTO, resolving the runtime
libc implementation, deeper panic dispatch, wake behavior or other caller
relocations. No normalization, new byte windows or gate changes.

## Replay

Linux AMD64, Python 3.12.3, pyelftools 0.32, Capstone 5.0.7 and rustc
1.95.0. From repository root, provision missing public archives once
(the original libc input was already cached). The verifier checks each
against the lock before extraction.

```sh
set -e
mkdir -p work/mio
for stem in mio-1.0.2 mio-1.0.4 mio-1.2.0 mio-1.2.4 mio-1.2.5 mio-1.2.6 tokio-1.45.1 libc-0.2.191; do
  file=work/mio/$stem.crate
  test -f "$file" || curl -fsSL "https://static.crates.io/crates/${stem%-*}/$stem.crate" -o "$file"
done
```

Offline checks use sequential rustc invocations with edition 2021,
-O and checked overflow. Run with assertions enabled.

```sh
set -e
P=research/work-items/RE-002-node115-dep-vendored-crates-mio-proof
make doctor
make verify
python3 -B "$P/verify.py" > work/mio/replay.log
diff -u "$P/offline.log" work/mio/replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
