"""Verify the exact source-side signed input order for archive-block. No transaction execution."""
from pathlib import Path
import re

from model import require, sha

DB = Path("src/node115-db")
ALLOY = DB/"vendor/alloy-consensus-2.1.1/src"
NAMES = ("Legacy", "Eip2930", "Eip1559", "Eip4844", "Eip7702")
FIELDS = [
    "nonce gas_price gas_limit to value input",
    "chain_id nonce gas_price gas_limit to value input access_list",
    "chain_id nonce max_priority_fee_per_gas max_fee_per_gas gas_limit to value input access_list",
    "chain_id nonce max_priority_fee_per_gas max_fee_per_gas gas_limit to value input access_list "
    "max_fee_per_blob_gas blob_versioned_hashes",
    "chain_id nonce max_priority_fee_per_gas max_fee_per_gas gas_limit to value input access_list "
    "authorization_list",
]


def source():
    files = {}

    def text(path):
        b = path.read_bytes()
        files[str(path)] = sha(b)
        return b.decode()

    def body(src, key):
        chunk = src.split(key, 1)[1].split("\n    }", 1)[0]
        return " ".join(chunk.split())

    def contains(src, *parts):
        start = 0
        for part in parts:
            pos = src.find(part, start)
            require(pos >= start, "missing or reordered source "+part)
            start = pos+len(part)

    checked = (DB/"archive-block/checked.rs").read_text()
    require("pub type SignedTransaction = EthereumTxEnvelope<TxEip4844>;" in checked,
            "archive type")
    d = ALLOY/"transaction"
    envelope = body(text(d/"envelope.rs"), "pub fn tx_hash(&self) -> &B256 {")
    signed = text(ALLOY/"signed.rs")
    contains(signed, "pub const fn new_unhashed", "hash: OnceLock::new()",
             "pub fn hash(&self) -> &B256", "self.hash.get_or_init(|| self.tx.tx_hash(&self.signature)")
    contains(text(d/"hashable.rs"), "self.tx_hash_with_type(signature, self.ty())",
             "RlpEcdsaEncodableTx::tx_hash_with_type(self, signature, ty)")
    contains(text(d/"rlp.rs"), "fn rlp_encode_signed(", "self.rlp_header_signed(signature).encode(out)",
             "self.rlp_encode_fields(out)", "signature.write_rlp_vrs(out, signature.v())",
             "fn eip2718_encode_with_type(", "out.put_u8(ty)", "self.rlp_encode_signed(signature, out)",
             "fn tx_hash_with_type(", "self.eip2718_encode_with_type(signature, ty, &mut buf)",
             "keccak256(&buf)")
    sig = text(DB/"vendor/alloy-primitives-1.7.3/src/signature/sig.rs")
    contains(body(sig, "pub fn write_rlp_rs("), "encode(&self.r, out)", "encode(&self.s, out)")
    contains(body(sig, "pub fn write_rlp_vrs("), "v.encode(out)", "self.write_rlp_rs(out)")
    orders = []
    for tag, name in enumerate(NAMES):
        require(f"Self::{name}(tx) => tx.hash()," in envelope, name+" missing")
        rust = text(d/(name.lower()+".rs"))
        impl = rust.split(f"impl RlpEcdsaEncodableTx for Tx{name} {{", 1)[1]
        encoder = body(impl, "fn rlp_encode_fields(")
        observed = re.findall(r"self\.(\w+)(?:\.0)?\.encode\(out\);", encoder)
        require(observed == FIELDS[tag].split(), "encoded fields "+name)
        if tag == 0:
            contains(impl, "fn rlp_encode_signed(", "self.rlp_encode_fields(out)",
                     "signature.write_rlp_vrs(out, to_eip155_value(signature.v(), self.chain_id))",
                     "fn tx_hash_with_type(", "self.rlp_encode_signed(signature, &mut buf)",
                     "keccak256(&buf)")
            contains(rust, "Some(id) => 35 + id as u128 * 2 + y_parity as u128",
                     "None => 27 + y_parity as u128")
        orders.append(dict(variant=name, type_prefix=tag or None,
                           signed_fields=observed+["y_parity" if tag else "v", "r", "s"]))
    return dict(files=files, signed_rlp=orders)
