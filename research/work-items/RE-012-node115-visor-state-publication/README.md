# RE-012 — What does the node publish after reading the slow ABCI state?

Component `node-runtime`. The only binary is the 105,896,032-byte Linux
x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
Coordinates are hexadecimal VAs with exclusive ends.

## Evidence

Change types: non-ui

Proof of change: [visor.rs](../../../src/node-runtime/src/stream_msg/visor.rs)
implements the node's six-field state, staged snapshot, hourly history and
loop. [stream_msg.rs](../../../src/node-runtime/src/stream_msg.rs) exports
the types. [The runtime manifest](../../../src/node-runtime/Cargo.toml)
enables serde on the existing Chrono 0.4.38 source. Both the runtime and
application locks resolve the same dependencies offline. The timestamp
fields here and in [block timing](../../../src/node-runtime/src/stream_msg/latency.rs)
use Chrono's native serializer.

Test results and runtime logs: [validation.txt](validation.txt) contains
builds, offline timings, comparison output, Rust and Python tests and
outstanding failures. [Tests](../../../src/node-runtime/tests/visor_publication.rs)
read the staged result before the history clock, force forward and backward
rotations, and fail parent preparation and temporary writes separately.
The [client](driver.rs) writes only inside isolated synthetic homes. No
captured program was run. No keys, chain operations or public networking.

## Observed control flow and data

The [earlier task census](../RE-008-visor-abci-states-log-115/) and
[sleep-loop analysis](../RE-001-node115-visor-state-publish-loop/) bind
5a39630..5a3983c via the closure table at 64b8b18. The helper formerly
described as a possible parser is a writer. The data flow through 50de010
runs from the observed state to a new buffer and then to a file.

* Calls via 64e0f98 and 64e0fa0 build the daily stream visor_abci_states
  and switch it to hourly. 5648400 receives the payload and get_visor_state.
  It writes a 64-byte result at rsp+e8. The publisher asks for a path
  through 5942870. The name at 64b7f70 is visor_abci_state. It does not
  satisfy the ten-byte abci_state test, so the 459f60 json suffix is selected.
  The two templates at 43d024 and 44f615 give
  `{home}/hyperliquid_data/visor_abci_state.json`.
* 50de010 checks the path and its extension. The JSON path reserves
  128 bytes, supplies two spaces for indentation and calls 51adf60.
  After serialization 15020f0 prepares the parent and 15024a0 stages
  the write. The [staging path evidence](../RE-012-node115-ip-config-file/)
  covers the same target helpers. A nonzero result from 50de010 reaches
  node/src/node.rs:914:42 before history or sleep.
* 4e3fe00 reads a fresh UTC time through 64e0990. It selects the writer
  for that time and hands 50e50b0 a timestamp followed by a reference
  at +10. The opening bracket is written at 50e50ed, the timestamp
  at 50e5112, a comma at 50e513d, and the state via 51addb0 at 50e5151.
  The closing bracket at 50e51d4 and LF at 50e521b precede 14c37f0.
  The enclosing writer publishes the timestamp and checks both extra
  flush flags. There is no unconditional flush at the end of this loop.
* The relative five-second wait follows publication. EINTR retries with
  the residual. An empty residual returns directly to the next read.
  The Rust loop uses the standard Linux sleep implementation. Each
  cadence run stops by unwinding from the second synthetic request.

The [existing field census](../RE-008-visor-abci-state-115/) describes
the value passed to the rolling writer. Both serializers use these same
operands. The earlier two context names in the registry are retained.

| Field | Offset | Pretty entry | Compact entry |
| --- | --- | --- | --- |
| hardfork_version | 10 | 507d670 | 5077210 |
| initial_height | 18 | 507d670 | 5077210 |
| height | 20 | 507d670 | 5077210 |
| scheduled_freeze_height | 0 and 8 | 509b5b0 | 5088ed0 |
| consensus_time | 28 | 508f390 | 5076270 |
| wall_clock_time | 34 | 508f390 | 5076270 |

50fc010 writes unsigned decimal digits. The optional case uses a tag
and value or the literal null. The timestamp entries pass through
4fcd720 and 4fcd860 to 57a6f10. This formatter dereferences the borrowed
value, calls the date Debug implementation, emits T and tail-calls
the time Debug implementation. The third timestamp in the hourly record
is independent of both fields.

## Validation and remaining gaps

[publication.py](publication.py) interprets the pinned x86 instructions
from task entry through the next read or a failure boundary. Real routes
include name and extension selection, the two JSON bodies, entry routines,
the integer digit loop, array framing, LF and residual sleep. Synthetic
boundaries supply state, time, formatted timestamp text, string assembly,
allocation, known ASCII key copies, directory preparation, moves, active
stream selection, final byte writes and sleep results. The Rust client
uses actual temporary files. [check_files.py](check_files.py) compares the
complete output of two builds to the interpreted buffers. [cases.tsv](cases.tsv)
retains all inputs and both byte strings in hexadecimal. The 98,127-byte
comparison includes four-byte length prefixes added by the client.
The [records](records.json) include first distinguishing cases for 17
one-byte corruptions and separate preparation, move, sleep and retry cases.

The first builds using a per-field adapter produced different serializer
extents. Using Chrono directly, serde_json raw_value and unbounded_depth,
checked arithmetic and two vector element sizes in [the probe](probe.rs)
reproduces seven complete FDEs in two builds. The second vector type keeps
the allocator's element layout arguments live. [verify.py](verify.py)
checks each compiler FUNC and four-byte PC32, PLT32 and GOTPCREL field,
including the linked destination, literal or helper and the relevant
source locations. It flips each byte once and requires both instruction
and displacement checks to detect drift. Vendor source path prefixes
differ. [rebuilt.hex](rebuilt.hex) is the concatenated raw compiler output.

| Function group | Bytes | Registry treatment |
| --- | ---: | --- |
| Both state serializers | 853 | Existing ABCI windows |
| Pretty key and end | 850 | Existing dependencies |
| Compact and pretty timestamp entries | 570 | New serde_core dependencies |
| Borrowed Display with Chrono date and time | 81 | New core dependency |

Of 2,354 bytes, 264 are relocation fields. All 2,090 other bytes agree.
No new first-party byte credit. The other generated helpers, including
the alternative MessagePack writer, are preserved separately. The
publisher uses the JSON route. No identity is claimed for the whole
loop, all helpers, absolute pointers or the linked ELF. The source
accepts a state callback and supplied home, UTC clock and random draw.
The move uses literal mv arguments and omits shell expansion and job
diagnostics. Native lock ownership, runner scheduling and global
initialization are outside this comparison.

## Offline replay

Run from the repository root with Rust 1.95.0. The allocator uses the
locked cache for the [existing ownership probe](../RE-012-node115-gossip-error-ownership/).
DEPS_DIR can point to an already built release directory for that probe.
The runtime uses an empty Cargo home.

```sh
for n in 59 60
do
    CARGO_BUILD_JOBS=2 TMPDIR=/dev/shm bash research/work-items/RE-012-node115-visor-state-publication/build.sh work/runtime-gossip-115/build$n
done
python3 -B research/work-items/RE-012-node115-visor-state-publication/verify.py work/runtime-gossip-115/build{59,60}
```
