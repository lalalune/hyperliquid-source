# RE-012 #3927 | Which writers accompany fills and EVM RPC?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `524f4b8e6c3582222bc9abdcafddcd9e38e03987`.
The writer selection in #11149 (`7adac285933c50483f273e3400e0e67514ae64f7`)
led to this check. The existing auxiliary configuration tracked the
seven explicit writer flags and the optional clearinghouse selector.
It omitted two base names that the native setter requests.

## Static observations

[static.log](static.log) uses ELF virtual addresses. The
[reader and poller trace](../../RE-008-output-flags-path-115/README.md)
tracks the one-byte shift into the setter. Both 0x2aec025 and 0x2cb7645
call through 0x64e7428 to 0x51cf360. The daily and hourly call slots
0x64e0f98 and 0x64e0fa0 resolve to 0x1546700 and 0x1546000.

* The reader puts `write-fills` in byte +0x19. The setter loads +0x1a
  into EBP at 0x51cf38f. The two tests at 0x51cf4cf and 0x51cf71f
  skip both writer slots when clear (0x51cf728) and otherwise select
  `node_fills` (0x91fccb, 10 bytes). The successful daily and hourly
  calls at 0x51cf8d6 and 0x51cf8ec lead to 0x51cf960 with no further
  flag test. That instruction selects `node_twap_statuses`
  (0x91fcd5, 18 bytes). Its daily and hourly calls at 0x51cfd5f and
  0x51cfd75 precede the raw book check at 0x51cfdf6.
* Reader +0x22 is `serve-evm-rpc`, loaded from setter +0x23 at
  0x51cf3d5. Both 0x51d0490 and 0x51d06db branch on R14B. When clear,
  the file path uses the 22 bytes at 0x91fd49 and calls the two writer
  helpers at 0x51d06f8 and 0x51d070e. When set, 0x51d04f9 calls
  0x5b57a00. Its 0x5b57a56 loads the same bytes from 0x93ed59 and
  0x5b57a6a and 0x5b57a7b call both helpers. The optional clearinghouse
  writer follows the EVM paths. At 0x51d08d5 the first word is tested
  against the absent sentinel 0x8000000000000000. A present empty value
  still selects the 29-byte name at 0x91c33c.

## Rust comparison

`src/node-runtime/src/aux.rs` projects the reader settings to base names
in construction order. `src/hl-node/src/cli.rs` uses that projection when
parsing either run command and keeps the existing conflict check.
`OutputSettings::enabled_writer_names` still reports the seven switches.
The configured base names describe successful setup. This scope excludes
directory suffixes, collisions, actual opens, database failures and
event writes. No captured code ran and no byte match or gate is claimed.

[tests.log](tests.log) gives locked offline commands and selected raw
output, omitting compiler chatter, warnings, machine paths and thread IDs.
To reproduce the negative case first apply only
`src/hl-node/tests/cli_and_workspace.rs` to the base. Both the default
and fills assertions fail. Apply the two source changes for the passing
run. The RPC case checks that TWAP precedes raw book diffs and that the
empty selector follows the EVM writer. Only parser and runtime tests ran.

## Reproduce static excerpts

From the repository root, omit objdump symbol labels and trailing spaces.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
readelf --version | head -1
readelf --debug-dump=frames --wide "$elf" |
    grep -E ' FDE .*pc=0+(564d390|2aeaef0|2cb6500|51cf360|5b57a00|1546700|1546000)\.'
readelf -Wr "$elf" | grep -E '^0+64e(0f98|0fa0|7428) '
for span in 92ab66:92ab71 92ac47:92ac54 91fccb:91fcfa 91fd49:91fd5f 93ed59:93ed6f 91c33c:91c359; do
    objdump -s --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |
        sed -n '/^ [0-9a-f]\{6\} / {s/ *$//;p;}'
done
for span in 564d3bc:564d3d4 564d508:564d51e 564d5cd:564d5d7 564d60c:564d611 564d61d:564d621 \
    2aeb5c6:2aeb5d4 2aebb55:2aebb73 2aec025:2aec02b 2cb6be6:2cb6bf4 2cb7175:2cb7193 2cb7645:2cb764b \
    51cf38b:51cf398 51cf3b0:51cf3b3 51cf3cd:51cf3da 51cf3ea:51cf401 51cf40d:51cf412 \
    51cf4bc:51cf4f3 51cf716:51cf752 51cf8d6:51cf8f2 51cf932:51cf97b \
    51cfd5f:51cfd7b 51cfdcb:51cfdff 51d0490:51d0499 51d04d9:51d04fe \
    51d06db:51d0714 5b57a56:5b57a81 51d08c0:51d08e4 51d0907:51d0931; do
    objdump -d -w -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$elf" |
        sed -n '/^ [0-9a-f]*:/ {s/ <.*$//;s/ *$//;p;}'
done
```
