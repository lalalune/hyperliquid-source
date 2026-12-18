# RE-012 #3911: connector diagnostic payload projection

Component: transport, dependency helper reached by Stream::connect from TcpClient
connect poll. Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference snapshot: `d448906aa8ddf1433cf75a57e8d4757c278f0a54`
(coordinator/w11). New independent MIT Rust recovery; no gate or registry edit.

## New result

The complete FDE `0x4ecdf60..0x4ecdf81` projects the diagnostic payload at
object +56 only when all 16 supplied discriminator bytes equal the constant
at `0x4503e0`. It returns zero otherwise. The function performs an unaligned
16-byte load, byte equality, a 16-bit equality mask, and a conditional move;
there are no calls or branch edges. `recovery.rs` reproduces all eight
instructions with Rust 1.95.0. Both complete bodies are 33 bytes: **29 raw-equal
positions, four different PC-relative displacement bytes**. No linked raw
identity or whole-component identity is claimed.

The source object has exactly one `R_X86_64_PC32` relocation, at +8, addend -4,
to `.LCPI0_0` in `.rodata.cst16`. Its full 16-byte data equals the target operand's
resolved data. The comparison excludes only that four-byte field from byte
comparison and validates the data destination separately; it does not edit,
place, transplant or pad either code body. Two independent rustc invocations
produce byte-identical complete objects. No dependency download or Cargo
workspace is needed for this leaf.

## Ownership and original evidence

All coordinates are original ELF virtual addresses. `observations.json` retains
both full compact bodies, hashes, decoded instructions, the actual source
relocation and these incoming edges:

- Connector call `0x5ab415f` targets `0x4ece1f0`.
- Its call `0x4ece214` targets constructor `0x4ece530`.
- Constructor instruction `0x4ece535` selects table `0x649e448`.
- Table slot +24 (`0x649e460`) has an actual `R_X86_64_RELATIVE` relocation
  whose addend is the recovered function `0x4ecdf60`.

Replay decodes the actual `.eh_frame` bounds for the leaf and checks that each
incoming instruction belongs to its recorded FDE. The single basic block
covers the entire leaf. No LSDA-driven cleanup is needed inside this leaf;
constructor cleanup and overall connector unwind equivalence remain outside
this packet. This advances the diagnostic table's projection slot, not the
previous worker's destructor at `0x4ecde40`.

The call chain is observation. “Diagnostic payload projection” and a likely
Rust type discriminator/downcast role are inferences. The exact original Rust
type name, stable meaning of these 16 bytes, other vtable slots and all callers
are unresolved. This is dependency-helper evidence, not first-party transport
byte credit. The source uses an opaque byte constant, not a fabricated Rust
TypeId. Constructor behavior is not re-recovered here.

Overlap review covered existing RE-012 #3911 packets, connector-children,
RE-002 TCP formatting/error helper packets, checkpoint diagnostic-construct,
and the byte-window registry. The existing wrapper and conversion recoveries
were excluded. No registered window or Python/Rust recovery for these exact
projection addresses was found on this snapshot. Seed candidates explicitly
contain no inferred reference-address seeds. Prior queued diagnostic-drop work
was not restored or repeated.

## Replay and controls

At repository root on the supplied Linux box:

```sh
python3 -B research/work-items/RE-012-i3911-transport-rebuild-diagnostic-project/replay.py
(cd research/work-items/RE-012-i3911-transport-rebuild-diagnostic-project && sha256sum -c MANIFEST.sha256)
```

Python 3, pyelftools, Capstone 5.0.7, repository `fde_extents`, and installed
rustc 1.95.0 are required. The exact compiler version and flags are recorded.
Builds are sequential (one job each); scratch objects go under ignored work/.
Default replay takes no arguments and compares regenerated observations
exactly. `--write` is solely the explicit observation regeneration mode.
Neither captured binaries nor generated machine code run. No network is used.

The replay statically evaluates both decoded bodies against scalar expected
results for **36,756 cases**: the exact token, zeros, all-ones, reversed bytes,
every alternative value at every one of its 16 positions, and nine object
words including zero, unaligned values, signed-boundary values and unsigned
wrap boundaries. A zero projected word can represent a successful comparison
in the abstract wrapping controls; it is not evidence of a valid null object.
This is a bounded instruction evaluator, not a captured runtime differential
test. The expected input domain requires 16 readable bytes at RSI; the object
word is not dereferenced. Memory faults and object validity are not simulated.

**86 corruption controls** bypass the artifact hash gate: flip one bit at each
of 33 byte positions on each side, truncate/extend each body, and corrupt each
of 16 constant bytes. Every corruption is rejected by instruction/data checks.
The exact token is a positive control; all one-byte alternatives are negative
controls. PC-relative field corruptions must still resolve to the correct
full data, rather than passing a blind mask.

## Verification and remaining gaps

`verification.txt` records focused replay, manifest and whitespace checks and
`make doctor verify` / `make reproduce` results. Verbose baseline logs remain
under ignored work/. Full-suite/catalogue validation belongs to the coordinator.
No existing code, imported evidence, shared registries or generated files changed.

This closes only one complete leaf and its constant binding. There is no claim
about allocator or backtrace behavior, constructor semantics, type identity
across builds, other table entries, arbitrary-memory safety, linking placement,
or full connect/write poll equality. The connect and write mismatches remain.
Next: resolve the projected payload's formatter table and its concrete consumer
before integrating the inferred downcast operation into a transport API.
