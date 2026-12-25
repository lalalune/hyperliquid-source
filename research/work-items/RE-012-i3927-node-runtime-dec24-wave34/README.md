# RE-012 #3927, dec24 wave 34: download of a signed upload (1 FDE, 1,423 B)

- Target: Linux x86-64 hl-node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- No gate changes. The captured binary is parsed, never run. The harness is compiled, never run, and opens no socket.
- Result: `0x50d96c0` (node-runtime, 1,423 bytes) equals the compiled `download` outside the relocation fields, over its
  complete `.eh_frame` FDE. `tools/unwind_compare_115.py` gives `equal`.

## Observed

Arguments: the chain byte, the expected index and an optional path, taken by value.

1. With a path, the address is `<server>/<path>`. The server is the optional string at `+0x130` of the lazy settings
   `0x64f0210`, or the default of the chain: `dummy-url` for chains 0 and 1,
   `https://binaries.hyperliquid-testnet.xyz` for 2, `https://binaries.hyperliquid.xyz` for 3. `0x4e4c1f0` prepares it.
2. Without a path, chains 2 and 3 ask 35.75.72.69 and 35.79.176.46 on port 4005 with request kind 3 and a connect timeout
   of 5 seconds (`0x4e4bdb0`). The other chains give `invalid url`.
3. `0x1535e50` returns the text under the name `download_signed_indexed_upload`; `0x5258780` reads it as JSON.
4. `0x50da0e0` gets the upload, the chain and the index as a present option. On an error the upload is dropped; otherwise
   the upload (0x78 bytes) and the checked content (0x40 bytes) are returned.

This is the function of [the four instances of #3912](../RE-012-i3912-signed-indexed-download/), whose source form for
steps 1 to 3 is reused. There the signature and index checks are inside the function; here they are the call in step 4,
which also takes an absent index. [The snapshot packet](../RE-012-node115-gossip-artifact-snapshot/) describes its caller.

## What the bytes required

- The drop code of the upload stays a call. For that the JSON value needs its real variants; with an opaque 72-byte value
  it was inlined and the function was 1,482 bytes long.
- The JSON reader keeps its byte reader (bytes, position, buffer start) as one part, followed by the text.

## Inferred, not established

- All names. The checked content is only known by its size and a first word that is 0 or 1 on success.
- `0x50da0e0`, the JSON reader, the prepared requests and the text output are stand-ins here. Their bodies are not compared.

## Checks

`verify.py` checks the target digest, the complete FDE, equality outside relocation fields, that each direct call lands
on an FDE start or in the PLT, that referents and destinations correspond one to one, the address of `_rjem_sdallocx` and
`_Unwind_Resume`, and the texts and server table in the target. `--rebuild` makes two offline builds, each with an empty
`CARGO_HOME`, and requires the committed body. `--self-test` rejects one flipped bit at every byte outside the relocation
fields plus six structural corruptions. `anyhow` 1.0.86 comes from `src/node115-base/vendor`.
