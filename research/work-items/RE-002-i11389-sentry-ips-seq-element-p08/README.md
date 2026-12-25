# RE-002 #11389: SeqDeserializer<Copied<Iter<u8>>, rmp Error>::next_element_seed::<SentryIps> (1 function)

Node #115 function 0x233d5b0 (317 B, shape 2d0f513a80) matches one compiled body outside relocations (294 raw-equal bytes):

```rust
// serde_core 1.0.229, monomorphised for rmp-serde 1.3.0
<SeqDeserializer<Copied<slice::Iter<u8>>, rmp_serde::decode::Error> as SeqAccess>::next_element_seed::<PhantomData<SentryIps>>
```

## Observations (from the target)
- Iterator at [rsi] / [rsi+8] (slice::Iter<u8>), count at [rsi+0x10] incremented with an overflow check
  (panic_const_add_overflow, location operand checked).
- The byte goes to 0x264cf10 (registered serde_core Visitor::visit_u8, the Vec visitor default), whose code equals ours.
- Then the length check `len >= 3`, the 37-byte message "SentryIps can only have at most 2 IPs" at 0x937be8
  (constant checked), the Vec<Ipv4Addr> freed through the sdallocx GOT slot, and rmp Error::custom 0x18bdb30
  (registered; equal code).
- Called from 0x1835d70, which the dispatcher 0x1a4cce0 (registered alt-state-type-1a4cce0, ValidatorConfig rmp decoder) calls.

## Inferences
- rmp-serde 1.3.0 decode.rs any_inner passes a msgpack bin value to a visitor that wants a sequence as
  `SeqDeserializer::new(buf.iter().copied())`; the ValidatorConfig visitor reads its sentry_ips field from it.
- The window is library code (serde_core generic): component `foundation`, dependency `vendored-crates`.

## Build
The harness is a copy of RE-008-node115-consensus-identity-batch-32 (same lockfile, vendored crates, jemalloc,
bin b32_vote, codegen-units 3) plus a ValidatorConfig {key: u64, sentry_ips: SentryIps} rmp reader, so
next_element_seed keeps its own body. Negative results (seen during this work; only the last one is a logged build here):
- RE-008-alt-state-type-decoders state harness (16 units, workspace) builds a 317 B body with two
  instructions swapped (`mov edx,0x25` before `lea rsi`, 8 bytes); its SentryIps::deserialize has the same swap
  against 0x2cb1e00, which batch-32 matches. Rewriting the try_from body as `<= 2 -> Ok else Err` did not change that.
- A direct single caller of next_element inlines it; codegen-units 2 gives a 165 B body (control.py, offline.log).

## Reproduce
```
python3 research/work-items/RE-002-i11389-sentry-ips-seq-element-p08/rebuild.py            # replay against 115
python3 research/work-items/RE-002-i11389-sentry-ips-seq-element-p08/rebuild.py --build DIR  # fresh build, must equal record
python3 research/work-items/RE-002-i11389-sentry-ips-seq-element-p08/control.py DIR          # negative control (2 units)
```
Numbers are in offline.log. Window: shard research/byte-windows/dep-sentry-ips-seq-p08.json.
