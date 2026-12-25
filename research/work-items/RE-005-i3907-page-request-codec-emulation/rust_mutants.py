#!/usr/bin/env python3
"""Rust-side mutation controls; the runner is rust_mutants.py of the gossip-response packet."""
import pathlib
import runpy
import sys

RUNNER = pathlib.Path(__file__).resolve().parents[1] / "RE-005-i3907-gossip-response-decode-emulation/rust_mutants.py"
DE, ENC, NET = "bincode-fork/src/de.rs", "bincode-fork/src/enc.rs", "net-utils/src/stream_protocols.rs"
TEST, PAGE = ("bincode-fork", "page_request_emulation_115"), ("net-utils", "evm_kvs_page_emulation_115")
MUTANTS = (
    (NET, "row count read as usize", PAGE, "let count = decoder.read_u64()?;", "let count = decoder.read_usize()? as u64;"),
    (NET, "rows charged at the size of two vectors", PAGE, "type RowLayout = [u64; 4];", "type RowLayout = [u64; 6];"),
    (NET, "end marker is 2", PAGE, "            1 => Ok(Self::Done),\n            other => Err(DecodeError::UnexpectedVariant {\n                type_name: \"EvmKvsMsg\"",
     "            2 => Ok(Self::Done),\n            other => Err(DecodeError::UnexpectedVariant {\n                type_name: \"EvmKvsMsg\""),
    (DE, "request numbers swapped", TEST, "first: decoder.read_u64()?,\n                second: decoder.read_u64()?,", "second: decoder.read_u64()?,\n                first: decoder.read_u64()?,"),
    (DE, "request 2 refused", TEST, "2 => Ok(Self::Status),\n            found => Err(DecodeError::UnexpectedVariant {\n                type_name: \"GossipRpcRequest\"",
     "3 => Ok(Self::Status),\n            found => Err(DecodeError::UnexpectedVariant {\n                type_name: \"GossipRpcRequest\""),
    (DE, "reply rows charged at their Rust size", TEST, "decode_elements(decoder, 0x190)", "decode_elements(decoder, core::mem::size_of::<Self>())"),
    (DE, "blob charged as a vector", TEST, "blobs: decode_elements_with(d, 8,", "blobs: decode_elements_with(d, 24,"),
    (DE, "reply names another type", TEST, "consensus::rpc::RpcResponse>", "consensus::rpc::Response>"),
)

if __name__ == "__main__":
    sys.exit(runpy.run_path(str(RUNNER))["main"](MUTANTS))
