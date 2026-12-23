
#[cfg(test)]
mod hyper_evm_checks {
    use super::*;

    fn bin(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend([0xc4, bytes.len() as u8]);
        out.extend_from_slice(bytes);
    }
    fn key(out: &mut Vec<u8>, name: &str) {
        out.extend([0xd9, name.len() as u8]);
        out.extend_from_slice(name.as_bytes());
    }
    /// One block with an empty body, all records as sequences.
    fn block(number: u64) -> Vec<u8> {
        let mut out = vec![0x81];
        key(&mut out, "Reth115");
        out.extend([0x92, 0x92]);
        bin(&mut out, &[7; 32]);
        out.push(0x9f);
        for n in [32, 32, 20, 32, 32, 32] { bin(&mut out, &vec![1; n]); }
        out.extend([0xc5, 1, 0]);
        out.extend([0; 256]);
        bin(&mut out, &[0; 32]);
        for v in [number, 30, 20, 10] { bin(&mut out, &v.to_be_bytes()); }
        bin(&mut out, b"");
        bin(&mut out, &[3; 32]);
        bin(&mut out, &[4; 8]);
        out.extend([0x93, 0x90, 0x90, 0xc0]);
        out
    }
    fn rows(number: u64) -> Vec<(&'static str, Vec<u8>)> {
        vec![("state2", b"\x92\x81\xa7NoEvmDb\x90\x90".to_vec()),
             ("latest_block2", block(number)), ("is_initialized", vec![0xc3])]
    }
    fn decode(rows: &[(&str, Vec<u8>)]) -> Result<HyperEvm, String> {
        let mut out = vec![0x80 | rows.len() as u8];
        for (name, value) in rows { key(&mut out, name); out.extend_from_slice(value); }
        rmp_serde::from_slice(&out).map_err(|e| e.to_string())
    }

    #[test]
    fn defaults_and_order() {
        let mut fields = rows(5);
        fields.push(("unknown", vec![0x92, 1, 0xc0]));
        for _ in 0..fields.len() {
            fields.rotate_left(1);
            let evm = decode(&fields).unwrap();
            assert_eq!((evm.latest_block2.header.header.number, evm.is_initialized), (5, true));
            assert!(evm.mrb.is_none() && !evm.dt && !evm.ul && !evm.l1_transfers_enabled);
            assert!(evm.ft.is_empty() && evm.l1_to_evm_erc20_queue.is_empty() && evm.disabled_core_writer_actions.is_empty());
            for c in [&evm.small_block_context, &evm.big_block_context] { assert!(c.mempool.len == 0 && c.latest_block.is_none()); }
        }
        fields.push(("mrb", vec![9]));
        assert_eq!(decode(&fields).unwrap().mrb, Some(9));
    }

    #[test]
    fn rejected() {
        let mut fields = rows(5);
        for i in 0..3 {
            let mut less = fields.clone();
            let (name, _) = less.remove(i);
            assert_eq!(decode(&less).err().unwrap(), format!("missing field `{name}`"));
            let mut more = fields.clone();
            more.push(fields[i].clone());
            assert_eq!(decode(&more).err().unwrap(), format!("duplicate field `{name}`"));
        }
        fields[1].1 = block(u64::MAX);
        assert!(decode(&fields).err().unwrap().contains("block number"));
    }
}
