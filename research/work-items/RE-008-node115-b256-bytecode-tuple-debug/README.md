# RE-008 node #115: <(B256, Bytecode) as Debug>::fmt (2 windows, 1,628 B)

Static comparison against Linux x86-64 node #115
(a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301). Nothing from the
node is executed. The harness is built, never run.

## Result (from offline.log)

Both windows match outside relocation fields: 0x29f7dd0..0x29f80fe and 0x3d5c680..0x3d5c9ae,
814 B each, 738/738 non-relocation bytes equal, one compiled body, every relocation
destination decoded (verify.py). The default mode checks the committed bodies.bin.
"--build" rebuilds the harness and requires the same body. "--controls" shows two
source changes that each lose both windows.

## Observations

- Body: core tuple Debug (debug_tuple with an empty name, inlined). It writes "(" (or "(" plus
  newline in alternate mode), field 0 as "0x" plus 64 lower-case hex digits (alloy-primitives
  FixedBytes<32> Debug through const-hex: std_detect CACHE check, then the scalar loop or
  encode_ssse3 with length 0x20), ", ", field 1 through <&T as Debug>::fmt with &self.1 at
  +0x20, then ")".
- Field 1 formatters: 0x29af3f0 (called by 0x29f7dd0) and 0x4228670 (called by 0x3d5c680).
  Both begin by writing the 8-byte string "Bytecode" at 0x458d08, so T is a type whose Debug
  writes "Bytecode". Its fields are not recovered here. The harness type is a stand-in that
  only has to stay out of line.
- Neither window has a direct caller (owners.tsv: "only reached through a table").

## Build (harness/)

rustc 1.95.0, cargo release profile with ThinLTO and overflow checks, alloy-primitives 1.5.2
(default features off) and const-hex 1.14.0, the pins of RE-001-node115-b256-display. The
lockfile needs the crates.io sources once:
cargo +1.95.0 fetch --locked --manifest-path research/work-items/RE-008-node115-b256-bytecode-tuple-debug/harness/Cargo.toml

Build devices, not claims about the node source: a second user of <&Bytecode as Debug>::fmt
keeps it out of line, and a variable-length const_hex::encode call keeps this crate copy of
encode_ssse3 general. Without it the length is constant-propagated and both calls lose
"mov esi,0x20" (804 B instead of 814; first control in offline.log).

## Attribution

Generic core code (tuple Debug) instantiated for a (B256, Bytecode) pair: registered as
component foundation, dependency rust-core, like the field formatter 0x29af3f0. The pair
type and the table that reaches these functions are unknown.

## Reproduce

    p=research/work-items/RE-008-node115-b256-bytecode-tuple-debug
    python3 -B $p/verify.py
    python3 -B $p/verify.py --build
    python3 -B $p/verify.py --controls
    (cd $p && sha256sum -c MANIFEST.sha256)
