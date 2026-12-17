# RE-005 #3911 | What does a failed outbound TCP frame charge?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Negative controls used `40f195aadea7f5b49d61665da4ffe74cbeb00788`.
Final tests used `f23384c8885e456b1f5c4b253f3173f466f3c4a2` plus the
source hashes in [offline.log](offline.log). Neither the transport implementation nor the
[parent packet](../README.md) changed between those revisions.

## Observations

[target.log](target.log) uses ELF virtual addresses. FDE extents bound
inspection only. The parent packet's seven windows were checked against
the ELF by SHA-256 and all 292 rows by raw bytes.

* Constructor 0x4784d00 passes 0 and 1 separately to 0x4781450. The
  lookup packs the selector at bit 48 above the 16-bit port and IPv4
  word. At 0x4781640 it loads and retains the first shared pointer.
  The constructor copies the two first pointers from stack +8 and +0x20
  to stream +0x60 and +0x78 respectively.
* The [parent copy trace](../records.json) follows the five-byte prefix
  and selected body through the 4,000,000-byte cap at 0x2b7a7ca.
  At 0x2b7b23e the unsigned minimum becomes the requested length,
  stored at +0x100 and copied through +0x258 to +0x1e8. The initial
  path loads this into RCX at 0x2b7af23. At 0x2b7af8c..0x2b7af95
  the writer follows stream +0x78 and adds RCX to the u64 at pointer
  +0x10 before calling 0x5cdfc90. The latter reloads this length for
  the send import at 0x5cdfd3e. Thus selector 1 owns outbound traffic.
* A positive count advances the slice and loops to 0x2b7afc0 below
  the add. Tag 2 saves state 3. Signed table 0x604d0c maps state 3
  to 0x2b7b31a, which reloads remaining length and jumps to 0x2b7afb1.
  State 0 instead enters at 0x2b7af70 above the charge. The second
  writer has the same split at 0x5ab6796 and 0x5ab6ae5.
* On send failure the non-0x0d classification at 0x5cdfd65 returns
  tag 1. This and zero progress reach conversion at 0x2b7b042.
  Given a non-null error return in R14, 0x2b7b217 branches to frame
  cleanup before selecting another chunk. No counter reversal appears
  on this path. The other classification can retry inside 0x5cdfc90.

## Implementation and controls

`FramedTcpStream::send_bytes` in `src/net-utils/src/tcp.rs` now wraps the
existing blocking writer when traffic recording is requested. FrameSender
offers the entire remaining chunk each time. Only full consumption arms
the next charge. This preserves the adapter's Interrupted retry, original
errors, single flush and successful-frame LZ4 statistics.

[negative.log](negative.log) uses the same in-memory tests in
`src/net-utils/src/tcp/send_traffic.rs` for two controls. The first
extracts the original completion-only logic into a generic test helper
because the public stream requires a real socket. The retry success
passed and four errors retained only the seeded three bytes. The second
control charges every attempt and fails both retries, including 23
instead of 11 for requests of 8, 6 and 6 bytes. Both controls exited 101.

[offline.log](offline.log) records all five passing twice, three selected
sender tests and four poll controls. A failed retry charges 4,000,000
without its unstarted tail. Zero progress in the one-byte tail charges
4,000,001. Other checks cover compressed wire length, failed flush of
an empty frame, both outbound totals, another peer and inbound isolation.
Logs retain Cargo output from Running onward, omitting build warnings.

## Reproduce

Run from the repository root with the existing `make index fde-index`
outputs. Python 3.12.3 and GNU binutils 2.42 were used. The disassembly
log selects the displayed addresses and removes symbol annotations.

```bash
set -e
B=artifacts/node/115/hl-node
sha256sum "$B"
objdump --version | head -1
objdump -h "$B" | grep -E ' \.text | \.rodata '
grep -E '^0x(4781450|4784d00|2b7a290|5ab5be0|5cdfc90)\b' work/index/node-115-fde.tsv
python3 - <<'PY'
from pathlib import Path
import hashlib, json, struct
elf = Path('artifacts/node/115/hl-node').read_bytes()
p = json.loads(Path('research/work-items/RE-012-node115-owned-frame-send/records.json').read_text())
assert hashlib.sha256(elf).hexdigest() == p['target_sha256'] == 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'
for w in p['windows']:
    a, b = (int(w[k], 16) - 0x1000 for k in ('start','end'))
    assert hashlib.sha256(elf[a:b]).hexdigest() == w['sha256']
    assert elf[a:b] == b''.join(bytes.fromhex(r[1]) for r in w['rows'])
    print('verified', w['start'], w['end'], len(w['rows']), 'rows')
for t in (0x604d0c, 0x93a0e4):
    for i in (0, 3):
        d = struct.unpack_from('<i', elf, t + 4*i)[0]
        print(hex(t), i, hex(d), '->', hex(t+d))
PY
readelf -Wr "$B" | grep -E '064eb088 |064dffc8 '
for range in 4781450:4781872 4784d00:4784e17 2b7a290:2b7b523 5ab5be0:5ab6cdc 5cdfc90:5cdfe4b; do
    objdump -d -Mintel -w --start-address=0x${range%:*} --stop-address=0x${range#*:} "$B"
done
```

Run the four commands beginning with CARGO_TARGET_DIR in offline.log
on the patch. For the first negative control, use a disposable base tree
with the new test file and append the following to src/net-utils/src/tcp.rs,
including the leading blank line. Run the first test command. For the
second, start from the patch and replace `if self.start_chunk {` with
`if true {` and repeat the first command.

```rust

#[cfg(test)]
mod send_traffic;

#[cfg(test)]
fn write_recorded<W: Write>(
    writer: &mut W,
    payload: &[u8],
    port: u16,
    peer: IpAddr,
    rec: &mut TrafficRecorder,
) -> Result<(usize, bool), TcpError> {
    let (wire_len, compressed) = write_frame(writer, payload, port)?;
    rec.record(Direction::Out, peer, wire_len);
    Ok((wire_len, compressed))
}
```

## Limits

The synchronous per-IP and aggregate counters are adapter projections.
The native key also includes the context port. Atomic sharing, overflow,
timer scheduling, error conversion internals and flush semantics of
arbitrary writers remain outside this result. The parent Capstone replay
requires 5.0.7, while this host has 4.0.2, so raw window checks and GNU
disassembly were used here. No captured execution, sockets, compiled
byte comparison, masking or gate change. Rust 1.95.0 remains for integration.
Next check synchronous compression statistics on failed writes against
the separate +0x40 handle.
