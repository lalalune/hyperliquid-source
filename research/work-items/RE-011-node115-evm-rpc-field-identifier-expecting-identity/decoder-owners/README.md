# RE-011 #3922 — Which decoders use the shared field writer?

Linux x86-64 evm-rpc, node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision 33e51cbf7ccb2e95ac77fae7e5937625645b578e. Static observation and owner inference.

## Reproduce

From the repository root using Python 3.12.3, Capstone 5.0.7 and GNU readelf 2.42.

```sh
p=research/work-items/RE-011-node115-evm-rpc-field-identifier-expecting-identity/decoder-owners
python3 "$p/replay.py" >work/owner.log
cmp work/owner.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Change types: non-ui

Test results: make doctor, make verify and make catalogue-check passed. Two matching static runs. Each of six associations rejected the adjacent table, an off-by-one callee and an off-by-one method target.

Proof of change: The parent packet left three owners unresolved. Each decoder loads two distinct tables into rdx at separate call sites. The field path passes a stack address in rsi to 0x1704de0 with a zero-sized visitor table whose +24 RELATIVE slot resolves to 0x174c730. The paired path gives a named writer through the same slot layout. The first two paired calls use GOT 0x64e0900 resolving to 0x5c54bd0. The last uses 0x1704de0 directly.

| ELF VA FDE, end excluded | Field table | Paired table → writer | Inferred owner from writer text | Field literals |
|---|---|---|---|---|
| 0x16fdba0..0x16fdf82 | 0x640bcf0 | 0x640e8c8 → 0x174c750 | JsonRpcResult::Success | result |
| 0x16fdf90..0x16fe4d2 | 0x640bd10 | 0x640e8e8 → 0x174c6f0 | JsonRpcResult::Error | error |
| 0x16fe920..0x16ff3b2 | 0x640bd30 | 0x640bcd0 → 0x174c710 | JsonRpcError | code, message, data |

At 0x16fe0a1 the first four bytes XOR with 0x6f727265 and byte four XORs with 0x72. A zero combined difference matches error. After the state check the call at 0x16fe0cf passes r12+32 to the third decoder. This independently connects the two error rows.

Runtime logs: [offline.log](offline.log) includes whole FDE hashes, selected raw instruction sequences, table headers, method targets and resolved text. No captured execution.

## Implementation and comparison

Static attribution only. The sibling linked-field-text comparison covers the shared writer. No new compiled windows or masks.

## Results and limitations

Three of three scoped table uses associated. No stripped symbol recovery, exhaustive reachability proof, helper implementation or gate requested. Next verify how the outer decoder orders attempts and disposes of failed candidates.
