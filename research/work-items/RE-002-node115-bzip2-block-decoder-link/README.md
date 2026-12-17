# RE-002 · Linked libbzip2 block decoder in node #115

The complete `BZ2_decompress` FDE at `0x6318940..0x631ce4d` agrees with GNU ld output at all **17,677 bytes**. The unlinked source object agrees at 17,537 positions. The source-linked 160-byte switch table also matches. The positive comparison uses zero masks.

The target is Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Baseline is `c268bfe32e04d18c3a6a4eda73f0539719d1622e`. This is one existing foundation native-libraries dependency window, `node115-vendor-6318940`. GNU ld receives the decoder and randomization-table objects. The separately compiled compressor only supplies placement observations and contributes zero compared code bytes.

## Reproduce

The input is the published bzip2-sys 0.1.13+1.0.8 archive (SHA-256 `225bff33b2141874fe80d71e07d6eec4f85c5c216453dd96388240f96e1acc14`) with its bundled libbzip2 1.0.8 C source. The wrapper records revision `f5f9d090d8a43b789ab9484ec1f78a46be076e62`. The compiled output retains the [upstream bzip2 license](BZIP2-LICENSE).

From the repository root, use Python 3, Ubuntu GCC 13.3.0-6ubuntu2~24.04.1, GNU ld and objcopy 2.42, and GNU objdump. The verifier performs a fresh offline build in a temporary directory. It only reads the captured executable as data.

```sh
bin=work/ubuntu-gcc13/bin
python3 -B research/work-items/RE-002-node115-bzip2-block-decoder-link/rebuild.py \
    ~/.cargo/registry/cache/*/bzip2-sys-0.1.13+1.0.8.crate \
    --cc "$bin/gcc" --ld "$bin/ld" --objcopy "$bin/objcopy"
```

Two independent clean builds each printed the following hashes.

```text
85e1ad3f72288a4e72063e10bb2f55bc4b4cd039f80c881163df9a70fa0b2c3f  linked-code.bin
8eca3e7c2530624996be8942eed88f40d70ba41e320936250da79e76d108b45f  linked-switch.bin
67d307680f0f39032814e0aec577565851ca93b5bb72a8718c8939acf6528006  linked-comparison.json
```

## Operand resolution

The input decoder's original code hash, 36 relocation offsets, types and addends agree with the [vendor census](../RE-002-node115-vendor-census/census.json). Its FDE record at `0x102b9c8` gives the full compared extent. GCC uses `-O3 -fPIC -ffunction-sections -fdata-sections -DBZ_NO_STDIO -D_FILE_OFFSET_BITS=64`. GNU objcopy promotes the local names for mergeable constants, with no change to the source code bytes. GNU ld runs with `-pie` to apply the two GOTPCRELX relaxations. The linker script receives independently established symbol and section addresses.

| Decoder field source | Fields | Placement evidence |
| --- | ---: | --- |
| PC32 vector constants | 25 | Seventeen of 22 complete aligned 16-byte literals occur once in target rodata. The other five use the same complete source vectors and addresses independently referenced by the compiled compressor. |
| PC32 jump-table base | 1 | All 40 source table relocations match at exactly one aligned target rodata position, `0x988038`. |
| PLT32 calls | 8 | The census identifies `BZ2_hbCreateDecodeTables` and `BZ2_indexIntoF`. The compressor's independently compiled PLT32 references to `bz_internal_error` identify `0x161dcf0`. The named target PLT identifies `memmove` and `__stack_chk_fail`. |
| REX_GOTPCRELX data references | 2 | The complete 2,048-byte `BZ2_rNums` source array occurs once in the target, at `0x64ff2a0`. GNU ld relaxes the original MOV references to LEA. |

For the five ambiguous vectors, the verifier authenticates both the source and target compressor body hashes. It computes addresses from its PC32 relocations, checks the full natural-alignment source literal at each address, then binds the decoder symbols by literal content. The decoder's original operands do not participate in that choice.

| Decoder symbol | Aligned candidate positions | Independently selected VA |
| --- | ---: | ---: |
| .LC0 | 3 | 0x454f60 |
| .LC1 | 7 | 0x456a40 |
| .LC2 | 5 | 0x456620 |
| .LC3 | 2 | 0x4503a0 |
| .LC7 | 4 | 0x451ec0 |

The input switch table contains 40 consecutive four-byte PC32 relocations to local decoder code, with zero unlinked bytes. For a prospective table base, the verifier predicts every signed entry from the decoder start VA, the corresponding source addend, the cell position, and the table base. It searches every 4-byte-aligned rodata position and finds one complete fit without reading the decoder's original table-base operand. GNU ld then emits the independently verified [switch table](linked-switch.bin) and the [complete decoder](linked-code.bin). [linked-comparison.json](linked-comparison.json) records original placement evidence, including the source-vector hashes and the VAs of witness fields.

## Controls and scope

Binding .LC1 to the same vector bytes at another aligned occurrence, `0x981000`, changed code offsets `0x1961..0x1963`. Moving the jump table forward four bytes changed code offset `0x11a` and all 40 linked table cells. Both negative link runs preserve the 17,677-byte code extent.

This result establishes the decoder's selected code, switch dispatch, and operand linkage under measured placement. The compressor served as a placement witness. Its full link, runtime behavior, and a unique source revision for the whole dependency remain open. No new interval or component gate is requested.
