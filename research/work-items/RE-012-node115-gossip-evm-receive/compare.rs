//! Compare the integrated decoder's status and post-read budget against
//! the native integer block projections. Input rows contain lengths only.
use node_runtime::{
    bincode_fork::{ByteVec, Decode, DecodeError, DecoderImpl, SliceReader, standard},
    net_utils::EvmKvsMsg,
};
use std::io::{self, BufRead};

fn length(data: &mut Vec<u8>, n: u64) {
    match n {
        0..=250 => data.push(n as u8),
        251..=65535 => {
            data.push(251);
            data.extend((n as u16).to_le_bytes());
        }
        65536..=4294967295 => {
            data.push(252);
            data.extend((n as u32).to_le_bytes());
        }
        _ => {
            data.push(253);
            data.extend(n.to_le_bytes());
        }
    }
}

fn main() {
    let mut cases = 0;
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let mut fields = line.split_whitespace();
        let limit = fields.next().unwrap().parse().unwrap();
        let rows: u64 = fields.next().unwrap().parse().unwrap();
        let used: u64 = fields.next_back().unwrap().parse().unwrap();
        let status = fields.next_back().unwrap();
        let mut data = vec![0];
        length(&mut data, rows);
        let mut decoded = Vec::new();
        let mut fields = fields.map(|x| x.parse::<u64>().unwrap());
        while let Some(n) = fields.next() {
            let mut field = |n, fill| {
                length(&mut data, n);
                let bytes = vec![fill; n as usize];
                data.extend_from_slice(&bytes);
                ByteVec(bytes)
            };
            decoded.push((field(n, 0x4b), field(fields.next().unwrap(), 0x56)));
        }
        let mut decoder =
            DecoderImpl::new(SliceReader::new(&data), standard().with_limit_bytes(limit));
        let result = EvmKvsMsg::decode(&mut decoder);
        assert_eq!(decoder.bytes_read(), used, "{line}");
        match status {
            "ok" => assert_eq!(result.unwrap(), EvmKvsMsg::Batch(decoded), "{line}"),
            "limit" => assert_eq!(result.unwrap_err(), DecodeError::LimitExceeded, "{line}"),
            _ => panic!("{line}"),
        }
        cases += 1;
    }
    println!("Matched {cases} decode results and final byte charges");
}
