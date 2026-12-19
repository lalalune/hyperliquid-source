//! Rebuild of core's tuple Debug instantiated for the staking signer pair
//! (Option<CSigner>, Option<CSigner>), reached in node #115 only through the
//! &T as Debug vtable 0x64a1810 that the map Debug at 0x4e03720 uses for its values.
//! CSigner and its Debug body are stand-ins: only the tuple formatter is compared.
use std::collections::BTreeMap;
use std::fmt;

#[derive(Clone, Copy)]
pub struct H160(pub [u8; 20]);

impl fmt::Display for H160 {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

/// 20-byte validator signer; Option<CSigner> is 21 bytes with alignment 1.
pub struct CSigner(pub H160);

impl fmt::Debug for CSigner {
    #[inline(never)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let a = self.0;
        write!(f, "{}", a)
    }
}

fn main() {
    let mut m: BTreeMap<u64, (Option<CSigner>, Option<CSigner>)> = BTreeMap::new();
    let n = std::env::args().count() as u64;
    m.insert(n, (Some(CSigner(H160([n as u8; 20]))), None));
    println!("{:?}", m);
}
