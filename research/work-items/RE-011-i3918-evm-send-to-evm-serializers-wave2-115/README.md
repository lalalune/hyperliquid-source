# RE-011-i3918-evm-send-to-evm-serializers-wave2-115

Clean-room `#![forbid(unsafe_code)]` Node `#115` (`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`) reconstruction of **4** uncovered first-party `evm` (`#3918`) MessagePack (`rmp_serde`) serializers totaling **1,335 bytes**:

| Window ID | Start VA | Size | Description | Relocs Placed | Raw-Equal Bytes |
| --- | --- | --- | --- | --- | --- |
| `node115-fp-i3918-evm-destination-call-write-5b05540` | `0x5b05540` | `501 B` | CGU3 `DestinationCall::serialize` (`ThinWriteSerializer`) | `14 / 16` | `493 / 501 B` (`98.40%`) |
| `node115-fp-i3918-evm-send-to-evm-data-field-233aa80` | `0x233aa80` | `278 B` | CGU1 `SerializeStruct::serialize_field::<Option<SendToEvmData>>` (`"send_to_evm_data"`) | `4 / 5` | `274 / 278 B` (`98.56%`) |
| `node115-fp-i3918-evm-send-to-evm-data-field-391ae30` | `0x391ae30` | `278 B` | CGU2 `SerializeStruct::serialize_field::<Option<SendToEvmData>>` (`"send_to_evm_data"`) | `4 / 5` | `274 / 278 B` (`98.56%`) |
| `node115-fp-i3918-evm-send-to-evm-data-field-5b688a0` | `0x5b688a0` | `278 B` | CGU3 `SerializeStruct::serialize_field::<Option<SendToEvmData>>` (`"send_to_evm_data"`) | `4 / 5` | `274 / 278 B` (`98.56%`) |
| **Total** | — | **1,335 B** | **4 first-party `evm` FDEs, 0 non-reloc diffs** | **26 / 31** | **1,317 / 1,335 B (`98.65%`)** |

## Verification

- `cargo +1.95.0 test --offline --locked` (unit tests in `src/main.rs`)
- `python3 -B -O verify.py --build --double-build --verify`
- `python3 -B -O -m unittest tests/test_evm_i3918_send_to_evm_serializers_wave2_115.py`

All placed relocations are derived strictly zero-peeking from disjoint `foundation` registered windows and unique printable-ASCII `.rodata` string anchors starting with each serialized field name. Unregistered callees remain honestly masked (`5` surviving relocations across the 4 windows).
