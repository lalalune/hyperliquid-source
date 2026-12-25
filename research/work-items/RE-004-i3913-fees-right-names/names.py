"""Give the decoder harness of RE-010-alt-trading-state-json-decoders the type names of #115: names.py RECORDS_RS.

BuilderShare becomes SubBuilder, and the fee records that #115 decodes with the same library functions are added.
"""
import sys
from pathlib import Path

path = Path(sys.argv[1])
text = path.read_text()
assert text.count("pub struct BuilderShare") == 1
text = text.replace("BuilderShare", "SubBuilder")
types = '''/// Fee records under the names and keys that #115 has.
#[derive(De, Clone, Copy)] pub struct Discount(pub f64);
#[derive(De)] pub struct MmFees { pub maker_fraction_cutoff: f64, pub add: f64 }
#[derive(De)] pub struct StakeDiscount { #[serde(rename = "boms", alias = "boms_staked", alias = "bps_of_max_supply_staked")] pub boms: exch::Boms, pub discount: Discount }
#[derive(De)] pub struct FeeTiers { pub vip: Vec<exch::VipFees>, pub mm: Vec<MmFees> }
#[derive(De)] pub struct StakeDiscountTiers { pub tiers: Vec<StakeDiscount> }
/// The stored form of a set of nonces, and a record that holds one (sequence elements are read from single bytes too).
#[derive(De)] pub struct NonceSetDe(pub std::collections::BTreeSet<u64>);
#[derive(De)] pub struct NonceHolder { pub n: NonceSetDe, pub r: exch::FeeRateMapSerde }
#[derive(De)] pub struct NonceHolderB { pub n: NonceSetDe, pub m: NonceSetDe, pub o: Option<NonceSetDe> }
#[derive(De)] pub struct NonceHolderC(pub NonceSetDe, pub NonceSetDe);
/// Buffered forms: serde keeps the value as `Content` first.
#[derive(De)] #[serde(tag = "type")] pub enum Tagged { A { b: Option<SubBuilder>, o: Option<OrderBuilderInfo> }, B { v: Vec<SubBuilder> } }
#[derive(De)] #[serde(untagged)] pub enum Untagged { A(SubBuilder), B(Vec<SubBuilder>), C(OrderBuilderInfo) }
'''
head = "pub fn run(b: &[u8]) {\n"
assert text.count(head) == 1
uses = "".join("    use_it::<%s>(b); use_it::<Option<%s>>(b); use_it::<Vec<%s>>(b);\n" % ((t,) * 3) for t in (
    "exch::VipFees", "MmFees", "StakeDiscount", "FeeTiers", "StakeDiscountTiers", "NonceHolder", "NonceHolderB", "NonceHolderC", "Tagged", "Untagged"))
text = text.replace(head, types + head + uses)
path.write_text(text)
