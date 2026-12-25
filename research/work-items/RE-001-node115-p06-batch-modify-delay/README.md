# RE-001 #3906 · BatchModifyAction delay check behind the shared Error (0x3bf0630)

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. All addresses are ELF virtual
addresses. The node was only read, never executed.

## Result

One complete #115 function, the FDE 0x3bf0630..0x3bf09b3 (899 B), matches a Rust 1.95.0 ThinLTO
build of [src/lib.rs](src/lib.rs): 883 of 899 bytes are raw-equal and there are no differences
outside the four relocation fields. All four are rip-relative .rodata loads of f64 constants and
resolve to equal bytes (packet.py `operands`: 4 equal). 52 one-bit changes and one one-byte shift
are rejected. All numbers are in [offline.log](offline.log); per-field records are in
[records.json](records.json).

```rust
pub fn batch_modify_delay(p: &P, n: u32, mut it: std::slice::Iter<I56>) -> Result<f64, Error> {
    if n == 0 {
        return Ok(if it.all(|x| x.kind == 2 && x.side == 0) { 0.0 } else { p.hi });
    }
    let mut has0 = false;
    let mut has1 = false;
    for x in it {
        if x.kind != 2 { if x.kind == 3 { break } return Err(Error::E183) }
        let a = x.asset;
        if x.side == 1 { has1 = true } else if x.side == 0 { has0 = true } else { return Err(Error::E183) }
        if !(a < 100_000_000) && (a - 100_000_000) % 10 < 2 { return Err(Error::E185) }
    }
    if has0 && has1 { return Err(Error::E186) }
    if has0 { return Ok(0.0) }
    let cap = p.cap;
    let m = if p.tag != 0 { (n as f64 / 100_000_000.0).min(cap) } else { n as f64 / 100_000_000.0 };
    let r = 1.0 - m / cap;
    if !r.is_finite() || r < 0.0 || r > 1.0 { return Err(Error::E182) }
    let d = san(p.hi - p.lo);
    let t = san(r * d);
    Ok(fin(p.lo + t))
}
```

`Error` is the 418-variant layout of RE-001-i3925-vaults-error-drop (`src/tags.rs`, copied unchanged
from RE-001-node115-p06-millis-error). `san` keeps a finite non-negative value and maps anything else
to 0.0; `fin` maps +inf to `u64::MAX as f64` and otherwise applies `san`.

## Observations (#115)

- The only reference located is the tail jump at 0x37b9bbc in 0x37b9ba0, registered as
  `BatchModifyAction::delay_secs` (RE-010-node115-action-logic-byte-matches; listing at the end of
  offline.log). It passes `n = if [rsi+0x50] == 3 { [rsi+0x54] } else { 0 }`, the config pointer and
  the slice of 0x38-byte elements at `[rsi+8]`, `[rsi+0x10]`.
- Element fields read: byte +0 (compared with 1 and 0), byte +9 (2 continues, 3 ends the scan,
  anything else errors), u32 +0x20. Config fields read: u64 +0 (non-zero applies the `min`), f64
  +0x20, +0x28, +0x30.
- Error tags written: 0xb6 (ratio outside [0, 1] or not finite), 0xb7 (bad kind or side), 0xb9
  (u32 +0x20 at least 100,000,000 with (id - 100,000,000) % 10 < 2), 0xba (both side flags set). Ok is
  the niche tag 0x1a2 with the f64 at +8.

## Inferences and unknowns

- Component: action-wire, the component of the registered caller. First-party code, not a dependency.
- The field names (`side`, `kind`, `asset`, `lo`, `hi`, `cap`) are working names. What the
  100,000,000 asset-id range and the % 10 test select is not established here, nor the meaning of
  the four error variants.
- Source shape: the three negative controls in offline.log each change one line and each leaves
  differences outside relocations: testing side 0 first (28 differing aligned bytes), a `match` on
  side (901 bytes, 186 differing), and `a >= 100_000_000` for the bound (22 differing). The form
  above is the one found that reproduces the layout; other spellings may too.

## Replay

```sh
packet=research/work-items/RE-001-node115-p06-batch-modify-delay
bash $packet/build.sh "$TMPDIR/bmd"        # cargo +1.95.0 build --release --offline --locked
python3 -B $packet/tools/packet.py $packet --rebuild --objects "$TMPDIR/bmd/objects"
python3 -B $packet/tools/packet.py $packet --check
python3 $packet/tools/cmpsym.py "$TMPDIR/bmd/objects" 0x3bf0630 899 batch_modify_delay
```

`--check` needs only the target and bodies.bin. packet.py, relmatch.py, relnode.py and relobj.py are
copies of RE-001-node115-p06-millis-error/tools; cmpsym.py is new. New code is MIT.
