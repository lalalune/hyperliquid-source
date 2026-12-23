//! Stand-in for the evm_rpc crate around evm_write_forwarder.rs (node 115 0x17512c0 builds the module,
//! 0x16b4720 is RpcModule::<Forwarder>::new). MIT.
//! Forwarder layout (0xd0 B: base HttpClient 0xc8 B, chain u8 at +0xc8) is read from the caller 0x17512c0.
//! Build devices, not claims about the node: `filler` keeps this module codegen unit large and `second`
//! is a second caller of RpcModule::new; with codegen-units = 9 for this crate rustc puts RpcModule::new
//! in the unit of Arc::<Forwarder>::drop_slow and away from forwarder_module, as in node 115.
pub mod forwarder {
    use jsonrpsee::RpcModule;

    #[inline(never)]
    pub fn filler(x: &[u64]) -> u64 {
        let mut acc = 0u64;
        for (i, v) in x.iter().enumerate() {
            acc = acc.wrapping_add(match (v ^ i as u64) % 24 {
                0 => v.rotate_left(3), 1 => v.wrapping_mul(7), 2 => v ^ 0x55, 3 => v.count_ones() as u64, 4 => v / 3, 5 => v.leading_zeros() as u64,
                6 => v.rotate_right(5), 7 => v.wrapping_mul(11), 8 => v ^ 0xaa, 9 => v.trailing_zeros() as u64, 10 => v / 5, 11 => v.swap_bytes(),
                12 => v.rotate_left(13), 13 => v.wrapping_mul(17), 14 => v ^ 0x5a5a, 15 => v.reverse_bits(), 16 => v / 7, 17 => v.wrapping_sub(99),
                18 => v.rotate_right(17), 19 => v.wrapping_mul(23), 20 => v ^ 0xa5a5, 21 => v % 13, 22 => v / 9, _ => v.wrapping_add(i as u64),
            });
            let s = format!("{acc}-{i}"); acc = acc.wrapping_add(s.len() as u64);
        }
        acc
    }
    pub struct Forwarder { pub client: base::HttpClient, pub chain: u8 }
    pub fn second(chain: u8) -> RpcModule<Forwarder> { RpcModule::new(Forwarder { client: base::HttpClient::new(true), chain }) }
    #[inline(never)]
    pub fn forwarder_module(chain: u8) -> jsonrpsee::Methods {
        let mut m = RpcModule::new(Forwarder { client: base::HttpClient::new(false), chain });
        let _ = m.register_async_method("eth_sendRawTransaction", |p, ctx, _| async move {
            let s: String = p.one()?;
            Ok::<u64, jsonrpsee::types::ErrorObjectOwned>(s.len() as u64 + ctx.chain as u64 + ctx.client.timeout_secs as u64)
        });
        m.into()
    }
}
