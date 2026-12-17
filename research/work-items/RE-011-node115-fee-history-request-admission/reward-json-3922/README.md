# RE-011 #3922 — Empty percentile rows in eth_feeHistory

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested evm-rpc at `c095ccbd9b582d48519beb9b4c3e8a78f66d6cff`.
The [registration](../../RE-011-node115-fee-history-registration-binding/README.md)
binds the method. The [zero-count review](../zero-count-3922/README.md)
covers the early return and the common success bridge. This check follows
positive positional requests through the nested array writer.

## Result

For count 5 and explicit newest height 1, the interval is 0..=1.
The [offline replies](offline.log) use synthetic, transaction-free blocks.
The first two probes record discrepancies. The last four assert the reward
field against the complete interval. No handler or test source changed.

| Stored heights | Third argument | #115 static expectation | Rust result |
|---|---|---|---|
| none | `[]` | length mismatch, tag 9 | success with `"reward":[]` |
| 0 | `[]` | length mismatch, tag 9 | success with `"reward":[[]]` |
| 0, 1 | omitted or `null` | omit field | omitted in both |
| 0, 1 | `[]` | `"reward":[[],[]]` | matches |
| 0, 1 | `[50]` | one zero per block | `"reward":[["0x0"],["0x0"]]` |

The short-read comparison assumes the reader returns the indicated vector
to the length check. It does not predict how a particular storage backend
fails. In `handle_fee_history`, skipping missing heights leaves a shorter
vector that `FeeHistoryResult` faithfully emits. Changing how the serializer
handles empty vectors would leave that caller discrepancy unresolved.

## Observations and inference

[Original bytes](static.log) use half-open ELF VA spans without masks.
Each lies in an indexed FDE. The following offsets describe the selected
normal continuations, assuming successful allocation and writes.

* Write S = 2^63. A closing bracket at 0x2d0c275 leads to R13 = S
  at 0x2d0c372. The third argument reader at 0x1d6b8f8 calls 0x22a64b0.
  Matching null returns S. For the following closing bracket, table
  0x5cdf78 entry 0x5d minus 9 points to 0x1d6b963. An array instead
  reaches 0x1e2caee and 0x2680c70. The immediate close at 0x1dbe77d
  returns two zero flag bytes, so 0x2680cef branches to 0x2680d58
  with (capacity, pointer, length) = (0, 8, 0). S+1 signals error
  and S+2 takes the missing-item route. The successful tuple travels
  via 0x2d0c69f and 0x2d0c6fb to future +0x10, then +0x58 and +0xa8.
* The [adapter](../../RE-011-evm-fee-history-115/README.md) gives the
  range and reward selection. At 0x2a200c8 the effective count shrinks
  to height plus one when smaller. At 0x2a205df a different row count
  branches to cleanup at 0x2a20694 before the block loop. BPL becomes
  9 at 0x2a206ba, R15 becomes S at 0x2a207f8 and 0x2a208ab forwards
  BPL to the [verified error path](../verify.py) at 0x2a2093b
  (`-32602`, `invalid block range`).
* Each 0x3e0-byte block tests +0xa8 at 0x2a20d19. S skips to the next
  block. Otherwise length +0xb8 flows through stack +0x20. Zero takes
  0x2a20f2a to 0x2a210d0 with inner length zero. Tag 0x25 reaches
  0x2a2114e, then 0x2a21184 stores a 24-byte row and increments +0x138.
  At 0x2a21621 NEG of the original option word sets overflow only for
  S. JO at 0x2a21654 then restores S at stack +0x18. Present vectors
  preserve +0x128/+0x130/+0x138 as result +0x60/+0x68/+0x70.
* The outer poll copies those words from stack +0x230 through +0x5b0,
  +0x1b0 and +0x570 to +0x648. The common bridge preserves them.
  JO at 0x22e0aab excludes S before the field name, making the generic
  null arm at 0x2666ee7 unreachable here. The present path goes through
  0x2338940 and 0x25b4b40 to 0x2666ed0. It passes a span of 24 times
  the row count to 0x23523d0. The copy loop divides by 24 using a
  shift and modular inverse of three. At 0x23524b2 a zero-length row
  takes 0x2352480, stores (0, 8, 0) and still advances the row index.
* Writer 0x2586680 uses bytes at 0x5f1452/54/56 for open, comma and
  close via 0x22f2f70 (copy slot 0x64df508). It opens the inner array
  before 0x258672b sends zero length to the inner close at 0x2586836.
  It advances 24 bytes, clears the first-row flag and loops until the
  end pointer. Only then does it close the outer array at 0x2586860.
  This explains why even empty rows survive. No extra reward row
  accompanies the next-block fee.

## Reproduction

Run both blocks from the repository root. The first produces static.log.
Five in-memory controls change the length check, option branch, empty-row
copy, close target and stride. All five altered instructions were rejected.

```bash
python3 -B - <<'PY'
import capstone as cs
from tools import evm_fee_history115 as fee
im = fee.Image(fee.BINARY.read_bytes())
print(im.digest, 'capstone', cs.__version__)
for check in (im.call_rows, im.relocation_rows, im.branch_rows, im.field_gate_rows, im.external_symbol_rows):
    print(check.__name__, len(check()))
md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
_, fdes = fee.eh_frame_records(im.data, im.secs)
bounds = [(r['start'], r['end']) for r in fdes
          if im.index.get(r['start'], {}).get('fde') == r['fde']]
for span in """
2d0c275-2d0c295 2d0c363-2d0c37b 2d0c325-2d0c346 2d0c4e7-2d0c4f5
1d6b8e2-1d6b910 22a651c-22a65cd 1d6b92b-1d6b975
1e2caee-1e2cb7c 2680c8a-2680cb6 2680cd3-2680cf1 2680d58-2680d69
1dbe77d-1dbe789 1dbe7ff-1dbe803 2d0c5fc-2d0c60e 2d0c69f-2d0c6c5
2d0c6fb-2d0c710 2d0c76d-2d0c78a 2d0c7b1-2d0c7e7 2a1fda1-2a1fdb3 2a1fe4e-2a1fe68
2a200c1-2a200e1 2a200f7-2a2015e 2a205c2-2a20600 2a20694-2a206bd
2a207ee-2a207fb 2a20872-2a208b3 2a2092b-2a20949 2a20636-2a2065e
2a20b0d-2a20b22 2a20d0f-2a20d26 2a20d5e-2a20d6a 2a20e9e-2a20eaa
2a20ed6-2a20f30 2a210d0-2a21103 2a21121-2a21130 2a21149-2a211a7
2a211d7-2a21200 2a215f1-2a21664 2a2167e-2a21683 2a216b7-2a216e5
2a21782-2a217b1 2a20a22-2a20a4c 2a20a60-2a20a98
2d0c87c-2d0c89c 2d0c944-2d0c95c 2d0ca28-2d0ca50 2d0cacb-2d0cafb
22e0aa6-22e0ac5 2338940-2338959 25b4b52-25b4bc6 2666edd-2666f33
235244d-2352474 2352480-23524b4 2352540-235255f
2586691-2586731 2586836-258687b 22f2f87-22f2fa3 22f3075-22f309a
""".split():
    a,b = (int(x,16) for x in span.split('-'))
    assert any(lo <= a < b <= hi for lo,hi in bounds)
    data = im.read(a,b-a,executable=True)
    assert sum(i.size for i in md.disasm(data,a)) == len(data), span
    print(span, data.hex())
for va,want in [(0x5ce0c8, (0x1d6b963-0x5cdf78).to_bytes(4,'little')),
                (0x5eac40,b'reward'),(0x459f48,b'null'),(0x5f1452,b'[{,:]')]:
    data = im.read(va,len(want))
    assert data == want
    print(hex(va),data.hex())
for va,offset,mask,want in [(0x2a205df,1,1,'jne 0x2a20694'),
                           (0x2a21654,0,1,'jo 0x2a2167e'),
                           (0x23524b2,0,1,'je 0x2352480'),
                           (0x258672b,2,0x2a,'je 0x2586836'),
                           (0x258684f,3,8,'add r12, 0x18')]:
    code = bytearray(im.read(va,15,executable=True))
    for changed in (False,True):
        if changed:
            code[offset] ^= mask
        i = next(md.disasm(code,va))
        actual = i.mnemonic+' '+i.op_str
        print(hex(va),i.bytes.hex(),actual,'PASS' if actual == want else 'REJECT')
        assert (actual == want) != changed
PY
```

Capture stdout and stderr of this block for offline.log. The probe appends
a main function to the existing fixture helpers on stdin. Only reconstructed
Rust runs. The 13 Rust tests and 33 adapter tests passed independently
of the two short-read mismatches.

```bash
set -euo pipefail
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/reward3922/target
uname -sm
rustc -V
cargo -V
python3 -V
objdump --version | head -1
sha256sum artifacts/node/115/hl-node src/evm-rpc/{Cargo.lock,tests/fee_history_handler.rs,src/fee_history_result.rs,src/handlers.rs}
cargo build -q --locked --offline --manifest-path src/evm-rpc/Cargo.toml
deps=$CARGO_TARGET_DIR/debug/deps
{
  cat src/evm-rpc/tests/fee_history_handler.rs
  cat <<'RS'
fn main() {
    for (rows, suffix, tail) in [
        (0, ",[]", None), (1, ",[]", None),
        (2, "", Some("")), (2, ",null", Some("")),
        (2, ",[]", Some(r#","reward":[[],[]]"#)),
        (2, ",[50]", Some(r#","reward":[["0x0"],["0x0"]]"#)),
    ] {
        let mut db = InMemoryEvmRpcBackend::new(ChainName::Mainnet);
        for n in 0..rows {
            db.insert_block(block(n, (10, 0, 100), None, None, vec![]));
        }
        let params = format!(r#"[5,"0x1"{suffix}]"#);
        let reply = fee_history(db, &params);
        println!("rows={rows} {params} {reply}");
        let Some(tail) = tail else {
            println!("expected invalid block range, error returned = {}", reply.contains(r#""error":"#));
            continue;
        };
        assert_eq!(reply.matches(r#""reward":"#).count(), usize::from(!tail.is_empty()));
        assert!(reply.ends_with(&format!(r#""oldestBlock":"0x0"{tail}}}}}"#)));
    }
}
RS
} | rustc --edition 2021 -A dead_code -L dependency="$deps" \
  --extern evm_rpc="$CARGO_TARGET_DIR/debug/libevm_rpc.rlib" \
  --extern global_constants="$(echo "$deps"/libglobal_constants-*.rlib)" \
  -o work/reward3922/probe -
work/reward3922/probe
cargo test -q --offline --locked --manifest-path src/evm-rpc/Cargo.toml \
  --test fee_history_zero_count --test fee_history_handler --test fee_history_result
python3 -B research/work-items/RE-011-node115-fee-history-request-admission/verify.py
python3 -B -m unittest tests.test_evm_fee_history115
```

No captured execution, storage replay, compiled identity or gate claim.
Next check how the in-memory caller should propagate incomplete reads
before appending the next-block fees.
