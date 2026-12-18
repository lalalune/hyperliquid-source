# RE-007 #3920 · Placeholder bytes in the raw-equal count of identity batch 9 (review finding dex9-5)

Component `dex-registry`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Review finding dex9-5: `raw_equal_bytes` of [identity batch 9](../RE-007-node115-dex-registry-identity-batch-9/README.md)
counts bytes inside relocation fields where the object file zero placeholder happens to equal the linked byte.
Those bytes are not reconstructed. This packet **measures** them with `byte_progress.compare` over the committed
`bodies.bin` and `census.json`. It changes no window.

## Observations ([offline.log](offline.log), [result.json](result.json))

| Set | Windows | Bytes | Raw-equal | Relocation bytes | Placeholder-equal | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| All batch 9 | 253 | 282,826 | 265,087 | 18,672 | 933 | 264,154 |
| First-party dex-registry | 34 | 131,089 | 123,711 | 7,644 | 266 | 123,445 |

For every window, raw-equal minus placeholder-equal equals `equal_non_relocation_bytes` (asserted per window).

## Inference

- The batch raw-equal number overstates reconstructed bytes by 933 (0.35 %); for first-party registry windows by 266.
- `research/catalogue/byte-coverage.json` already reports `equal_non_relocation_bytes` next to `raw_equal_bytes`
  for each component; that is the figure to cite for reconstructed bytes. The batch census is left unchanged, as
  its raw-equal definition is the registry-wide one.
