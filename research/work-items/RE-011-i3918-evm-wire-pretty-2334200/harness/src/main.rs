// Clean-room MIT GlobalAlloc wrapper over std::alloc::System matching the presence of a
// custom #[global_allocator] in node #115 so RawVecInner::reserve preserves the register
// length update (inc rax; mov [r14+0x10], rax) on 0x2334200 and 0x2336d60.
use std::alloc::{GlobalAlloc, Layout};
struct AllocWrapper;
unsafe impl GlobalAlloc for AllocWrapper {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 { unsafe { std::alloc::System.alloc(l) } }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) { unsafe { std::alloc::System.dealloc(p, l) } }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 { unsafe { std::alloc::System.realloc(p, l, n) } }
}
#[global_allocator]
static GLOBAL: AllocWrapper = AllocWrapper;

use prims::H160;
use prims::U256;
use serde::Serialize;
use std::collections::BTreeMap;

pub mod evm {
    use prims::H160;
    use prims::U256;
    use serde::Serialize;

    #[derive(Serialize)]
    pub struct L1ToEvmNative {
        pub wei: U256,
        pub user: H160,
    }

    #[derive(Serialize)]
    pub struct SendToEvmData {
        pub a: [u64; 8],
        pub b: [u64; 3],
    }

    #[derive(Serialize)]
    pub struct L1ToEvmErc20 {
        pub token: u64,
        pub system_address: H160,
        pub contract: H160,
        pub wei: U256,
        pub user: H160,
        pub send_to_evm_data: SendToEvmData,
    }

    pub use hlevm::{EvmBlock, Reth115Block};
}
use evm::{L1ToEvmErc20, L1ToEvmNative};

pub struct Disp(pub u64);
impl Serialize for Disp {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> { s.collect_str(&self.0) }
}

#[derive(Serialize)]
pub struct F0 { pub fld0_0: bool, pub fld0_1: Option<H160>, pub fld0_2: Vec<u64>, pub fld0_3: Option<H160>, pub fld0_4: Option<H160> }
#[derive(Serialize)]
pub struct F1 { pub fld1_0: Vec<String>, pub fld1_1: u64, pub fld1_2: Disp, pub fld1_3: F0, pub fld1_4: U256, pub fld1_5: i64 }
#[derive(Serialize)]
pub struct F2 { pub fld2_0: H160 }
#[derive(Serialize)]
pub struct F3 { pub fld3_0: Vec<u64> }
#[derive(Serialize)]
pub struct F4 { pub fld4_0: Disp, pub fld4_1: F0, pub fld4_2: U256, pub fld4_3: Disp }
#[derive(Serialize)]
pub struct F5 { pub fld5_0: Option<u64> }
#[derive(Serialize)]
pub struct F6 { pub fld6_0: Vec<String>, pub fld6_1: Vec<u64>, pub fld6_2: F1, pub fld6_3: Vec<u64> }
#[derive(Serialize)]
pub struct F7 { pub fld7_0: H160, pub fld7_1: bool, pub fld7_2: F4, pub fld7_3: bool, pub fld7_4: bool, pub fld7_5: u64, pub fld7_6: u64 }
#[derive(Serialize)]
pub struct F8 { pub fld8_0: Option<u64>, pub fld8_1: Vec<u64> }
#[derive(Serialize)]
pub struct F9 { pub fld9_0: Vec<u64>, pub fld9_1: u32, pub fld9_2: i64, pub fld9_3: Option<u64>, pub fld9_4: Option<u64>, pub fld9_5: Vec<u64>, pub fld9_6: Option<u64> }
#[derive(Serialize)]
pub struct F10 { pub fld10_0: u32, pub fld10_1: u64, pub fld10_2: Option<H160>, pub fld10_3: F6 }
#[derive(Serialize)]
pub struct F11 { pub fld11_0: bool, pub fld11_1: Vec<String> }
#[derive(Serialize)]
pub struct F12 { pub fld12_0: i64 }
#[derive(Serialize)]
pub struct F13 { pub fld13_0: u64, pub fld13_1: i64, pub fld13_2: H160 }
#[derive(Serialize)]
pub struct F14 { pub fld14_0: Option<H160>, pub fld14_1: u32, pub fld14_2: F12 }
#[derive(Serialize)]
pub struct F15 { pub fld15_0: i64, pub fld15_1: Vec<u64>, pub fld15_2: F13, pub fld15_3: F13, pub fld15_4: Vec<u64>, pub fld15_5: String }
#[derive(Serialize)]
pub struct F16 { pub fld16_0: u64, pub fld16_1: Option<H160>, pub fld16_2: F11 }
#[derive(Serialize)]
pub struct F17 { pub fld17_0: F13 }
#[derive(Serialize)]
pub struct F18 { pub fld18_0: F13, pub fld18_1: u64, pub fld18_2: F15 }
#[derive(Serialize)]
pub struct F19 { pub fld19_0: Vec<u64> }
#[derive(Serialize)]
pub struct F20 { pub fld20_0: Option<u64>, pub fld20_1: U256, pub fld20_2: Disp, pub fld20_3: F17, pub fld20_4: Option<H160> }
#[derive(Serialize)]
pub struct F21 { pub fld21_0: Option<H160>, pub fld21_1: F20, pub fld21_2: Vec<String>, pub fld21_3: F18, pub fld21_4: U256 }
#[derive(Serialize)]
pub struct F22 { pub fld22_0: Option<H160>, pub fld22_1: u32, pub fld22_2: String, pub fld22_3: F18, pub fld22_4: H160 }
#[derive(Serialize)]
pub struct F23 { pub fld23_0: i64, pub fld23_1: F22 }
#[derive(Serialize)]
pub struct F24 { pub fld24_0: Option<H160>, pub fld24_1: bool, pub fld24_2: i64, pub fld24_3: Vec<String>, pub fld24_4: H160 }
#[derive(Serialize)]
pub struct F25 { pub fld25_0: i64, pub fld25_1: u32, pub fld25_2: Vec<u64> }
#[derive(Serialize)]
pub struct F26 { pub fld26_0: H160, pub fld26_1: bool, pub fld26_2: u32, pub fld26_3: F24, pub fld26_4: Vec<u64>, pub fld26_5: String, pub fld26_6: H160 }
#[derive(Serialize)]
pub struct F27 { pub fld27_0: F22, pub fld27_1: String, pub fld27_2: Disp, pub fld27_3: Option<H160>, pub fld27_4: Vec<String> }
#[derive(Serialize)]
pub struct F28 { pub fld28_0: F24, pub fld28_1: bool, pub fld28_2: String, pub fld28_3: String }
#[derive(Serialize)]
pub struct F29 { pub fld29_0: F27, pub fld29_1: i64, pub fld29_2: Option<u64>, pub fld29_3: bool, pub fld29_4: bool, pub fld29_5: F25, pub fld29_6: U256 }
#[derive(Serialize)]
pub struct F30 { pub fld30_0: F26, pub fld30_1: Option<H160> }
#[derive(Serialize)]
pub struct F31 { pub fld31_0: String, pub fld31_1: F27 }
#[derive(Serialize)]
pub struct F32 { pub fld32_0: bool, pub fld32_1: F29, pub fld32_2: Vec<u64> }
#[derive(Serialize)]
pub struct F33 { pub fld33_0: F30, pub fld33_1: F31, pub fld33_2: i64, pub fld33_3: F31, pub fld33_4: Vec<String> }
#[derive(Serialize)]
pub struct F34 { pub fld34_0: F32, pub fld34_1: F29, pub fld34_2: bool }
#[derive(Serialize)]
pub struct F35 { pub fld35_0: F30 }
#[derive(Serialize)]
pub struct F36 { pub fld36_0: Vec<u64>, pub fld36_1: F34, pub fld36_2: i64, pub fld36_3: Vec<u64>, pub fld36_4: H160, pub fld36_5: F34, pub fld36_6: Vec<String> }
#[derive(Serialize)]
pub struct F37 { pub fld37_0: F36, pub fld37_1: Option<H160>, pub fld37_2: H160, pub fld37_3: Option<H160>, pub fld37_4: String }
#[derive(Serialize)]
pub struct F38 { pub fld38_0: u32, pub fld38_1: Option<H160>, pub fld38_2: Vec<String>, pub fld38_3: F36, pub fld38_4: Vec<String>, pub fld38_5: u32, pub fld38_6: i64 }
#[derive(Serialize)]
pub struct F39 { pub fld39_0: Vec<u64>, pub fld39_1: u64, pub fld39_2: F37, pub fld39_3: Vec<String>, pub fld39_4: i64, pub fld39_5: Vec<String> }
#[derive(Serialize)]
pub struct F40 { pub fld40_0: u32, pub fld40_1: F39, pub fld40_2: Option<H160>, pub fld40_3: Option<H160> }
#[derive(Serialize)]
pub struct F41 { pub fld41_0: Option<H160>, pub fld41_1: F37, pub fld41_2: Option<H160> }
#[derive(Serialize)]
pub struct F42 { pub fld42_0: Vec<u64>, pub fld42_1: F39, pub fld42_2: Option<H160>, pub fld42_3: i64, pub fld42_4: F41, pub fld42_5: bool, pub fld42_6: F41 }
#[derive(Serialize)]
pub struct F43 { pub fld43_0: Option<u64>, pub fld43_1: Option<H160> }
#[derive(Serialize)]
pub struct F44 { pub fld44_0: F42, pub fld44_1: u32, pub fld44_2: H160, pub fld44_3: F40, pub fld44_4: Vec<u64>, pub fld44_5: F43, pub fld44_6: F40 }
#[derive(Serialize)]
pub struct F45 { pub fld45_0: Vec<String>, pub fld45_1: u64, pub fld45_2: Option<u64> }
#[derive(Serialize)]
pub struct F46 { pub fld46_0: F43, pub fld46_1: Vec<u64> }
#[derive(Serialize)]
pub struct F47 { pub fld47_0: Vec<u64>, pub fld47_1: String }
#[derive(Serialize)]
pub struct F48 { pub fld48_0: Disp, pub fld48_1: Vec<u64>, pub fld48_2: String, pub fld48_3: bool }
#[derive(Serialize)]
pub struct F49 { pub fld49_0: i64 }
#[derive(Serialize)]
pub struct F50 { pub fld50_0: F48, pub fld50_1: Option<u64> }
#[derive(Serialize)]
pub struct F51 { pub fld51_0: String, pub fld51_1: F47, pub fld51_2: F48, pub fld51_3: Option<H160>, pub fld51_4: F46 }
#[derive(Serialize)]
pub struct F52 { pub fld52_0: H160, pub fld52_1: Option<u64>, pub fld52_2: Disp, pub fld52_3: Option<H160>, pub fld52_4: u64, pub fld52_5: Option<H160> }
#[derive(Serialize)]
pub struct F53 { pub fld53_0: Vec<String>, pub fld53_1: F49, pub fld53_2: U256, pub fld53_3: Option<H160> }
#[derive(Serialize)]
pub struct F54 { pub fld54_0: u32 }
#[derive(Serialize)]
pub struct F55 { pub fld55_0: u32 }
#[derive(Serialize)]
pub struct F56 { pub fld56_0: F55, pub fld56_1: i64, pub fld56_2: u32, pub fld56_3: Option<H160>, pub fld56_4: bool }
#[derive(Serialize)]
pub struct F57 { pub fld57_0: F53, pub fld57_1: Option<H160>, pub fld57_2: F54, pub fld57_3: bool }
#[derive(Serialize)]
pub struct F58 { pub fld58_0: F53, pub fld58_1: F56 }
#[derive(Serialize)]
pub struct F59 { pub fld59_0: bool, pub fld59_1: H160 }

#[derive(Serialize)]
pub enum Ev { A(u64), B { x: u64, y: u64 } }
#[derive(Serialize)]
pub struct All { pub hash: Hex<32>, pub data: Data, pub other: Option<Hex<32>>, pub rb: Vec<SealedHeader>, pub body: Vec<BlockBody>, pub ev: Vec<Ev>, pub n: Vec<L1ToEvmNative>, pub e: Vec<L1ToEvmErc20>, pub f0: Vec<F0>, pub f1: Vec<F1>, pub f2: Vec<F2>, pub f3: Vec<F3>, pub f4: Vec<F4>, pub f5: Vec<F5>, pub f6: Vec<F6>, pub f7: Vec<F7>, pub f8: Vec<F8>, pub f9: Vec<F9>, pub f10: Vec<F10>, pub f11: Vec<F11>, pub f12: Vec<F12>, pub f13: Vec<F13>, pub f14: Vec<F14>, pub f15: Vec<F15>, pub f16: Vec<F16>, pub f17: Vec<F17>, pub f18: Vec<F18>, pub f19: Vec<F19>, pub f20: Vec<F20>, pub f21: Vec<F21>, pub f22: Vec<F22>, pub f23: Vec<F23>, pub f24: Vec<F24>, pub f25: Vec<F25>, pub f26: Vec<F26>, pub f27: Vec<F27>, pub f28: Vec<F28>, pub f29: Vec<F29>, pub f30: Vec<F30>, pub f31: Vec<F31>, pub f32: Vec<F32>, pub f33: Vec<F33>, pub f34: Vec<F34>, pub f35: Vec<F35>, pub f36: Vec<F36>, pub f37: Vec<F37>, pub f38: Vec<F38>, pub f39: Vec<F39>, pub f40: Vec<F40>, pub f41: Vec<F41>, pub f42: Vec<F42>, pub f43: Vec<F43>, pub f44: Vec<F44>, pub f45: Vec<F45>, pub f46: Vec<F46>, pub f47: Vec<F47>, pub f48: Vec<F48>, pub f49: Vec<F49>, pub f50: Vec<F50>, pub f51: Vec<F51>, pub f52: Vec<F52>, pub f53: Vec<F53>, pub f54: Vec<F54>, pub f55: Vec<F55>, pub f56: Vec<F56>, pub f57: Vec<F57>, pub f58: Vec<F58>, pub f59: Vec<F59> }

#[inline(never)]
pub fn dump(m: &BTreeMap<String, All>) -> Vec<u8> {
    serde_json::to_vec_pretty(m).unwrap()
}

macro_rules! grow { ($($m:ident $t:ty),*) => { $(pub mod $m {
    #[inline(never)]
    pub fn push(v: &mut Vec<$t>, x: $t) { v.push(x); v.reserve(std::hint::black_box(3)); }
})* } }
mod grow { grow!(b1 u8, b2 u16, b4 u32, b8 u64, b16 [u64; 2], b24 [u64; 3], b32 [u64; 4]); }
pub fn grow_all() {
    grow::b1::push(std::hint::black_box(&mut vec![]), 1);
    grow::b2::push(std::hint::black_box(&mut vec![]), 1);
    grow::b4::push(std::hint::black_box(&mut vec![]), 1);
    grow::b8::push(std::hint::black_box(&mut vec![]), 1);
    grow::b16::push(std::hint::black_box(&mut vec![]), [1; 2]);
    grow::b24::push(std::hint::black_box(&mut vec![]), [1; 3]);
    grow::b32::push(std::hint::black_box(&mut vec![]), [1; 4]);
}
#[used]
static KEEP: fn() = grow_all;

#[inline(never)]
pub fn dup_block(b: &rethp::Block) -> rethp::Block {
    b.clone()
}
#[used]
static KEEP_DUP: fn(&rethp::Block) -> rethp::Block = dup_block;

fn main() {
    let m: BTreeMap<String, All> = BTreeMap::new();
    let v = dump(&m);
    println!("{}", v.len());
}
// MIT. Vec-backed output for the second family of pretty JSON writers.
struct Buf<'a>(&'a mut Vec<u8>);

impl std::io::Write for Buf<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.write_all(bytes)?;
        Ok(bytes.len())
    }

    #[inline(always)]
    fn write_all(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        let v = &mut *self.0;
        v.reserve(bytes.len());
        let n = v.len();
        // SAFETY: reserve checked the sum and provided space for all input.
        // The input slice is disjoint from the exclusively borrowed vector.
        // Both paths initialize the complete suffix before publishing its length.
        unsafe {
            let dest = v.as_mut_ptr().add(n);
            if let [byte] = bytes {
                dest.write(*byte);
                v.set_len(v.len().unchecked_add(1));
            } else {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), dest, bytes.len());
                v.set_len(n.unchecked_add(bytes.len()));
            }
        }
        Ok(())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn append_empty_single_and_bulk() {
    use std::io::Write;
    for cap in [0, 1, 2, 16, 1024] {
        let mut v = Vec::with_capacity(cap);
        let mut expected = Vec::new();
        for b in [&b""[..], b"{", b": ", &[0xff; 257], b"}", b""] {
            Buf(&mut v).write_all(b).unwrap();
            expected.extend_from_slice(b);
            assert_eq!(v, expected);
        }
    }
}

#[test]
fn native_pretty() {
    let native = L1ToEvmNative { wei: U256([0; 4]), user: H160([0xff; 20]) };
    let mut output = Vec::new();
    serde_json::to_writer_pretty(Buf(&mut output), &native).unwrap();
    assert_eq!(output, serde_json::to_vec_pretty(&native).unwrap());
    let text = String::from_utf8(output).unwrap();
    assert!(text.starts_with("{\n  \"wei\": "));
    assert!(text.contains(",\n  \"user\": "));
}
// MIT. JSON-only Header field probe. The borrowed Data type models the Bytes layout.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Header {
    pub parent_hash: Hex<32>,
    #[serde(rename = "sha3Uncles")]
    pub ommers_hash: Hex<32>,
    #[serde(rename = "miner")]
    pub beneficiary: H160,
    pub state_root: Hex<32>,
    pub transactions_root: Hex<32>,
    pub receipts_root: Hex<32>,
    pub logs_bloom: Hex<256>,
    pub difficulty: U256,
    #[serde(with = "quantity")]
    pub number: u64,
    #[serde(with = "quantity")]
    pub gas_limit: u64,
    #[serde(with = "quantity")]
    pub gas_used: u64,
    #[serde(with = "quantity")]
    pub timestamp: u64,
    pub extra_data: Data,
    pub mix_hash: Hex<32>,
    pub nonce: Hex<8>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub base_fee_per_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withdrawals_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub blob_gas_used: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub excess_blob_gas: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_beacon_block_root: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub block_access_list_hash: Option<Hex<32>>,
    #[serde(skip_serializing_if = "Option::is_none", with = "optional")]
    pub slot_number: Option<u64>,
}

pub struct Hex<const N: usize>([u8; N]);
impl<const N: usize> Serialize for Hex<N> {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use std::fmt::Write;
        let mut t = String::from("0x");
        for b in &self.0 {
            write!(t, "{:02x}", b).unwrap();
        }
        s.serialize_str(&t)
    }
}
#[repr(C)]
pub struct Data(
    pub std::num::NonZeroUsize,
    pub &'static [u8],
    pub std::cell::Cell<usize>,
);
impl Serialize for Data {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        Ok(prefixed(self.1, s))
    }
}

// Only used for the infallible in-memory pretty JSON writer.
#[inline(never)]
fn prefixed<S: serde::Serializer>(bytes: &[u8], s: S) -> S::Ok {
    use std::fmt::Write;
    let mut hex = String::from("0x");
    for byte in bytes {
        write!(hex, "{byte:02x}").unwrap();
    }
    s.serialize_str(&hex).unwrap()
}
// MIT. Compact JSON wire records. Payload boundaries are layout probes.
#[repr(C)]
pub struct SealedHeader {
    pub header: Header,
    pub hash: Hex<32>,
}
impl Serialize for SealedHeader {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("SealedHeader", 2)?;
        st.serialize_field("hash", &self.hash)?;
        st.serialize_field("header", &self.header)?;
        st.end()
    }
}

#[derive(Serialize)]
pub struct BlockBody {
    pub transactions: Vec<TransactionSigned>,
    pub ommers: Vec<Header>,
    pub withdrawals: Option<Withdrawals>,
}

#[derive(Serialize)]
pub struct TransactionSigned {
    pub signature: Signature,
    pub transaction: TransactionWire,
}

// MIT. JSON serialization of existing wire fields only.
pub struct Signature {
    pub r: U256,
    pub s: U256,
    pub y_parity: bool,
}

pub struct Parity(u64);
impl Serialize for Parity {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        quantity::serialize(&self.0, s)
    }
}
pub struct SignatureFields {
    r: U256,
    s: U256,
    y_parity: Option<Parity>,
    v: Option<Parity>,
}
impl Serialize for SignatureFields {
    #[inline(never)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct;
        let mut st = s.serialize_struct("Signature", 3 + usize::from(self.v.is_some()))?;
        st.serialize_field("r", &self.r)?;
        st.serialize_field("s", &self.s)?;
        st.serialize_field("yParity", &self.y_parity)?;
        if self.v.is_some() {
            st.serialize_field("v", &self.v)?;
        }
        st.end()
    }
}
impl Serialize for Signature {
    #[inline(always)]
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let bit = u64::from(self.y_parity);
        SignatureFields {
            r: U256(self.r.0),
            s: U256(self.s.0),
            y_parity: Some(Parity(bit)),
            v: Some(Parity(bit)),
        }
        .serialize(s)
    }
}
type Address = H160;
type B256 = Hex<32>;
type Bytes = Data;


#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct AccessListItem { pub address: Address, pub storage_keys: Vec<B256> }
#[derive(Serialize, Default)]
pub struct AccessList(pub Vec<AccessListItem>);
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct Withdrawal {
    #[serde(with = "quantity")] pub index: u64,
    #[serde(with = "quantity")] pub validator_index: u64,
    pub address: Address,
    #[serde(with = "quantity")] pub amount: u64,
}
#[derive(Serialize)]
pub struct Withdrawals(pub Vec<Withdrawal>);
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxLegacyWire {
    #[serde(default, skip_serializing_if="Option::is_none", with = "optional")] pub chain_id: Option<u64>,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "wide")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip2930Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "wide")] pub gas_price: u128,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip1559Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "wide")] pub max_fee_per_gas: u128,
    #[serde(with = "wide")] pub max_priority_fee_per_gas: u128,
    #[serde(default)] pub to: TxKind,
    pub value: U256,
    pub access_list: AccessList,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip4844Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "wide")] pub max_fee_per_gas: u128,
    #[serde(with = "wide")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub blob_versioned_hashes: Vec<B256>,
    #[serde(with = "wide")] pub max_fee_per_blob_gas: u128,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct TxEip7702Wire {
    #[serde(with = "quantity")] pub chain_id: u64,
    #[serde(with = "quantity")] pub nonce: u64,
    #[serde(with = "quantity", rename = "gas", alias = "gasLimit")] pub gas_limit: u64,
    #[serde(with = "wide")] pub max_fee_per_gas: u128,
    #[serde(with = "wide")] pub max_priority_fee_per_gas: u128,
    pub to: Address,
    pub value: U256,
    pub access_list: AccessList,
    pub authorization_list: Vec<SignedAuthorizationWire>,
    pub input: Bytes,
}
#[derive(Serialize)] #[serde(rename_all = "camelCase")]
pub struct SignedAuthorizationWire {
    pub chain_id: U256,
    pub address: Address,
    #[serde(with = "quantity")] pub nonce: u64,
    pub y_parity: u8,
    pub r: U256,
    pub s: U256,
}
#[derive(Serialize)]
pub enum TransactionWire { Legacy(TxLegacyWire), Eip2930(TxEip2930Wire), Eip1559(TxEip1559Wire), Eip4844(TxEip4844Wire), Eip7702(TxEip7702Wire) }

mod quantity {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u64, s: S) -> Result<S::Ok, S::Error> {
        if std::hint::black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.collect_str(&format_args!("0x{:x}", *v))
    }
}
mod wide {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &u128, s: S) -> Result<S::Ok, S::Error> {
        if std::hint::black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        s.collect_str(&format_args!("0x{:x}", *v))
    }
}
mod optional {
    #[inline(never)]
    pub fn serialize<S: serde::Serializer>(v: &Option<u64>, s: S) -> Result<S::Ok, S::Error> {
        if std::hint::black_box(false) {
            return Err(serde::ser::Error::custom("e"));
        }
        match v {
            Some(n) => s.serialize_some(&format_args!("0x{:x}", *n)),
            None => s.serialize_none(),
        }
    }
}
pub enum TxKind {
    Create,
    Call(Address),
}
impl Serialize for TxKind {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Create => s.serialize_none(),
            Self::Call(a) => s.serialize_some(a),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zero_u256() -> U256 {
        U256([0; 4])
    }
    fn sample_addr() -> Address {
        H160([0x11; 20])
    }
    fn empty_data() -> Data {
        Data(std::num::NonZeroUsize::new(1).unwrap(), &[], std::cell::Cell::new(0))
    }
    fn sample_auth() -> SignedAuthorizationWire {
        SignedAuthorizationWire {
            chain_id: U256([999, 0, 0, 0]),
            address: sample_addr(),
            nonce: 7,
            y_parity: 1,
            r: U256([1, 0, 0, 0]),
            s: U256([2, 0, 0, 0]),
        }
    }

    #[test]
    fn signed_authorization_wire_layout_and_pretty_json() {
        assert_eq!(std::mem::size_of::<SignedAuthorizationWire>(), 128);
        let text = serde_json::to_string_pretty(&sample_auth()).unwrap();
        let keys = ["\"chainId\":", "\"address\":", "\"nonce\":", "\"yParity\":", "\"r\":", "\"s\":"];
        let mut prev = 0;
        for k in keys {
            let pos = text.find(k).expect(k);
            assert!(pos >= prev, "key out of order: {k}");
            prev = pos;
        }
        assert!(text.contains("\"nonce\": \"0x7\""));
        assert!(text.contains("\"yParity\": 1"));
    }

    #[test]
    fn transaction_wire_all_five_variants_pretty_json() {
        let variants = [
            (
                "Legacy",
                TransactionWire::Legacy(TxLegacyWire {
                    chain_id: Some(999),
                    nonce: 1,
                    gas_price: 2,
                    gas_limit: 21000,
                    to: TxKind::Create,
                    value: zero_u256(),
                    input: empty_data(),
                }),
            ),
            (
                "Eip2930",
                TransactionWire::Eip2930(TxEip2930Wire {
                    chain_id: 999,
                    nonce: 2,
                    gas_price: 3,
                    gas_limit: 21000,
                    to: TxKind::Call(sample_addr()),
                    value: zero_u256(),
                    access_list: AccessList(vec![]),
                    input: empty_data(),
                }),
            ),
            (
                "Eip1559",
                TransactionWire::Eip1559(TxEip1559Wire {
                    chain_id: 999,
                    nonce: 3,
                    gas_limit: 21000,
                    max_fee_per_gas: 4,
                    max_priority_fee_per_gas: 1,
                    to: TxKind::Call(sample_addr()),
                    value: zero_u256(),
                    access_list: AccessList(vec![]),
                    input: empty_data(),
                }),
            ),
            (
                "Eip4844",
                TransactionWire::Eip4844(TxEip4844Wire {
                    chain_id: 999,
                    nonce: 4,
                    gas_limit: 21000,
                    max_fee_per_gas: 4,
                    max_priority_fee_per_gas: 1,
                    to: sample_addr(),
                    value: zero_u256(),
                    access_list: AccessList(vec![]),
                    blob_versioned_hashes: vec![],
                    max_fee_per_blob_gas: 5,
                    input: empty_data(),
                }),
            ),
            (
                "Eip7702",
                TransactionWire::Eip7702(TxEip7702Wire {
                    chain_id: 999,
                    nonce: 5,
                    gas_limit: 21000,
                    max_fee_per_gas: 4,
                    max_priority_fee_per_gas: 1,
                    to: sample_addr(),
                    value: zero_u256(),
                    access_list: AccessList(vec![]),
                    authorization_list: vec![sample_auth()],
                    input: empty_data(),
                }),
            ),
        ];
        for (tag, tx) in variants {
            let text = serde_json::to_string_pretty(&tx).unwrap();
            assert!(text.contains(&format!("\"{tag}\":")), "missing variant {tag}");
            assert!(text.contains("\"chainId\":"), "missing chainId in {tag}");
            assert!(text.contains("\"gas\":"), "missing gas in {tag}");
        }
    }
}
type Writer<'a> = serde_json::Serializer<&'a mut Vec<u8>, serde_json::ser::PrettyFormatter<'static>>;
#[used] static SMALL: fn(&u64, &'static mut Writer<'static>) -> serde_json::Result<()> = quantity::serialize;
#[used] static BIG: fn(&u128, &'static mut Writer<'static>) -> serde_json::Result<()> = wide::serialize;
#[used] static OPT: fn(&Option<u64>, &'static mut Writer<'static>) -> serde_json::Result<()> = optional::serialize;
