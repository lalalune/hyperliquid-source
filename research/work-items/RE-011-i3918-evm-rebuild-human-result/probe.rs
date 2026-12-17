use node115_read_precompile_result::envelope::ReadPrecompileResult;
use human_recovery::result_human::append_human_result;
use std::io::{self, BufRead};
fn main() {
    for line in io::stdin().lock().lines() {
        let line = line.unwrap();
        let v: Vec<u64> = line.split_whitespace().map(|s| s.parse().unwrap()).collect();
        let (tag, map, gas, n, prefix, cap) = (v[0],v[1],v[2],v[3] as usize,v[4] as usize,v[5] as usize);
        let data: Vec<u8> = (0..n).map(|i| (i.wrapping_mul(73).wrapping_add(19)) as u8).collect();
        let value = match tag {
            0 => ReadPrecompileResult::Ok { gas_used: gas, bytes: &data },
            1 => ReadPrecompileResult::OutOfGas,
            2 => ReadPrecompileResult::Error,
            3 => ReadPrecompileResult::UnexpectedError,
            _ => panic!("bad tag"),
        };
        let mut out=Vec::with_capacity(cap);
        out.resize(prefix,0x71);
        append_human_result(value,map!=0,&mut out);
        let hex:String=out.iter().map(|b|format!("{b:02x}")).collect();
        println!("{}\t{}",out.capacity(),hex);
    }
}
