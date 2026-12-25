# RE-011 #3922 node #115 EVM RPC log adapter

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on `91fcc29cc492e69603a187bfca572386dc39fd7f` plus this packet.

## Evidence

Change types: non-ui

Test results: Linux AMD64, rustc +1.95.0. Commands below passed. After Boat synced main, make doctor and make verify passed (15,982 manifests). On the
initial base 9db3ecb8aeb997a60d0e196669550811521923cf, `make doctor` passed (analysis ready, exact rebuild unavailable).
`make verify` verified 39 imported files and pinned repositories then
failed in verify_packets with `Packet file digest mismatch: ../../../src/exchange/src/perp_trade_limits.rs`.
No full-suite or hosted results. Integration reviewer handles PR checks.

Proof of change: upgrade candidate for existing foundation row
`node115-alt-seq-tuples-w2-16d97d0` in
[the census](../RE-001-node115-alt-serde-json-seq-tuples-w2/census.json).
The String-labelled build and the bounded writer probe have the same
unrelocated method SHA-256. The receiver evidence below distinguishes them.
Retain 11/19 raw, with both four-byte fields independently explained.
No additional membership or gate changes.

Runtime logs: [offline.log](offline.log) records the RE-011 comparison,
three Rust tests and corrupt-input controls. Replay at repository root
with the existing #115 FDE index, Capstone and pyelftools.

```sh
p=research/work-items/RE-011-node115-nested-evm-rpc-040-proof
python3 "$p/verify.py" > work/nested040.log
diff -u "$p/offline.log" work/nested040.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Observations and placement

The [limiter rebuild](../RE-011-node115-evm-rpc-expensive-call-limiter-identity/comparison.txt)
and [earlier pairing](../RE-002-i3929-linked-bodies-rerun/README.md)
supply leads. The latter already lists the table. This check resolves the
specific write_fmt collision using a fresh Rust object and the reverse
edge from the method to its own table. The FDE index supplies offsets.
The verifier reads the CIE encoding and signed PC-relative FDE ranges
from .eh_frame, decodes complete bodies and checks local jump boundaries.

* After the 0x16e5ba0 call in selector 0x175d250, two zero checks on
  [rbx+0x50] bypass tracker warnings. Both fallthroughs install 0x16e4190
  alongside the nested arguments and pass tracker location 62:13 to
  0x150b310 through calls at 0x175d2f6 and 0x175d479.
* The callback pairs the formatter with 10,000 remaining bytes. Its RSI
  selects 0x640afa8. The null drop, size 16, alignment 8 and RELATIVE
  method pointers agree with the Rust object's table layout. Six tables
  share write_str 0x14cd3b0. Each final method references its own table.
  The selector callback fixes which copy applies here. Its +32 method
  agrees with all 251 bytes of peer 0x14c3e40.
* The +40 pointer fixes P's function base at 0x16d97d0. The callback
  call, peer 0x14ce760 and Arguments shim 0x1688720 independently select
  GOT 0x64df6f0 resolving to 0x1680500. Thus PC32 at +9 selects the
  callback table and GOTPCREL at +15 selects this slot. For each field
  compare signed destination + ELF addend (-4) - field VA against the
  original ELF. No patching or masking. The method moves RDX to RCX,
  RSI to RDX and loads RSI with that table before tail dispatch.
  Five substituted sibling addends and one bit flip in each method
  byte fail the structural or displacement checks.

## Behavioral interpretation and limits

The child base-log-stub is a compilation stand-in. Its Budget uses
get(..take) and skips a whole write on a split code point. In #115,
0x14cd3b0 subtracts length, zeros the new budget on underflow and walks
back over UTF-8 continuation bytes (signed comparison against 0xbf).
It forwards the prefix via slot +24. Successful exact exhaustion also
reaches the five-byte marker. The test contrasts the stub with the
existing node115-base LimitedDisplay on a single 9,999-ASCII-byte prefix
plus é and checks neighboring ASCII lengths. This is a synthetic
boundary input, with no assertion that a tracker error reaches that size.

Only write_fmt is measured for placement. The probe's str/char sizes
77/247 differ from target 73/251. The table establishes a limited writer
role, without establishing original type spelling, crate ownership,
sink execution or whole-adapter identity. No shared source edits,
captured execution, or live traffic.
