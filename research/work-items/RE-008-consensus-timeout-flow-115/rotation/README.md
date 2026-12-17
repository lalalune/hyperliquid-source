# RE-008 #3926 · Consensus timer priority on a fresh poll and resume

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static evidence only. Source snapshot `9e7c1d35aaa2625d810055d365f79b1e3e655c1b`.

**When both timers are ready, the second wins exactly at start 6**, assuming
no earlier non-timer wins. The start is drawn inside the selector on each
eligible poll. It can change on resume even when the done mask stays fixed.

## Evidence

[The parent fixture](../README.md) supplied start 5 in the joined flow and
injected all nine starts in isolation. [check.py](check.py) removes that
stub and follows the helper and its indirect TLS accessor in the authenticated
ELF using the existing static interpreter. [offline.log](offline.log) gives
half-open FDE ranges and file offsets, then the ordered traces. All addresses
below are ELF VAs. Tags omit the common high bit.

* The outer poll at `0x2af77f0` reaches `0x2af8906` via `0x2af7b3f` on
  initialization. It clears the word at object +0x1ac8 and builds a frame
  at +0x1ab8 pointing to that mask and +0x19a8. The latter holds pointers
  to +0x1728 and +0x1748. Resume byte 3 skips this setup at `0x2af7831`.
  Both paths reach `0x2af7c40` (`e8 db 4d 1e 00`) with RSI pointing to
  the frame. See [outer and selector bytes](../instructions.tsv).
* In `0x2cdca20`, let T be FS:0 minus 0x1130. With T+0x48 equal to 1,
  bytes 1,0 at T+0x44,+0x45 cause a call via `0x64e0520` and pending
  before any draw. Otherwise `0x2cdcadb` stores bound 9, and `0x2cdcaf5`
  calls `0x5ce2080`. Its `ff 10` at `0x5ce2092` uses the type-8 relocation
  at `0x64c6730` to `0x5cf32b0`, returning T for this TLS state.
* With T+0x38 bit 0 set, `0x5ce20a6` loads x,y from +0x3c,+0x40.
  The following arithmetic summarizes `0x5ce20ff..0x5ce2130`. Shifts are
  logical, with 32-bit intermediate words until the widening product
  (`49 0f af ce 48 c1 e9 20`).

```text
t = x XOR (x << 17)
z = t XOR (t >> 7) XOR y XOR (y >> 16)
sum = (z + y) mod 2^32
start = (u64(sum) * 9) >> 32
saved (x,y) = (y,z)
```

* Starts span 0 through 8. For steps 0 through 8 the numerator is at most
  16. The multiply and shift at `0x2cdcb84` compute its quotient by 9,
  then `0x2cdcb94` subtracts nine times that quotient. Each dispatch at
  `0x2cdcbae` is recorded from the actual jump destination. Table
  `0x60bec4` maps 5,6 to `0x2cdcd41`, `0x2cdcd7d`. When poll returns zero,
  `0x2cddc03` or `0x2cddbd4` clears only the winner's enabled byte, sets
  bit 5 or 6 and exits. Outer blocks `0x2af7ed2` and `0x2af7ed9` map
  selector tags 6,7 to event tags 2,3. The check stops after that store.

## Controls and limits

The read-only Rust baseline `c39f4149efbe97d4bd1f4aed73acc2920d84b24d`
fires the first timer on a tie. Its helper has no start input. Of 18
endpoint probes (two per bucket), both endpoints of the start-6 interval
`0xaaaaaaab..=0xc71c71c7` disagree with fixed first priority. The other
16 agree. Starts 5 and 6 use the fresh zero mask. Other starts and the
wrap, resume and mutation checks isolate the timers with mask `0x19f`.

A pending second at start 6 reaches the ready first on visit nine.
With both pending, TLS words (0x4000,0x12345678) give start 5 and return
status 1, state 3. Re-entering with the saved words and both ready gives
start 6. Exhausted budget instead leaves the words unchanged. Changing
only the bound to 8 or the shift to 33 in interpreter reads reverses the
winner at the lower edge. Neither mutation touches the ELF.

These probes assume initialized TLS and the same thread without intervening
draws. They retain the parent's service contracts including lookup success,
clock, reset and supplied poll replies. The yield service is counted only.
Cold seeding, real scheduling, competing channels, event handling after
dispatch and Rust integration remain open. No fairness, identity or gate
claim. A next check is how an intervening draw changes the resumed start.

## Reproduce from the repository root

```sh
d=research/work-items/RE-008-consensus-timeout-flow-115/rotation
w=work/re008-3926/rotation
mkdir -p "$w/timeout_flow"
(cd "$d" && sha256sum -c MANIFEST.sha256)
PYTHONPATH=tools python3 -B "$d/check.py"
python3 -B -m unittest tests.test_node115_consensus_timeout_flow
cargo +stable test --locked --offline --manifest-path src/node115-consensus/Cargo.toml --target-dir work/re008-3926/target --lib timeout_flow::tests
b=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5ce2080 --stop-address=0x5ce2148 "$b"
objdump -d -Mintel --start-address=0x5cf32b0 --stop-address=0x5cf3303 "$b"
```

For the before result with the prior Git objects available, use the
unmodified module blobs from that revision in the same scratch directory.

```sh
git cat-file blob 195f46758ba64617192beeb977934ea8b8466c67 > "$w/timeout_flow.rs"
git cat-file blob 0d9ee5dbec04503506082bcb903da9d53fa585da > "$w/timeout_flow/timer.rs"
cat > "$w/before.rs" <<'RS'
mod timeout_flow;
use timeout_flow::*;
fn main() {
    let mut a = TimerState { enabled:true, done:false };
    let mut b = a;
    let result = poll_timer_arms(&mut a,&mut b,0,0,false);
    println!("{result:?} {a:?} {b:?}");
}
RS
rustc +stable --edition=2024 -Adead_code "$w/before.rs" -o "$w/before"
"$w/before"
```
