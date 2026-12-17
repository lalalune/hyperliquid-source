// Synthetic boundaries only. No keys, signature parsing or network.
use ethers_core::types::transaction::eip712::Eip712Error;

pub struct Signature {
    pub index: u8,
    pub mode: u8,
}

fn digest(index: u8, mode: u8) -> [u8; 32] {
    match mode {
        0 => [0; 32],
        1 => [255; 32],
        _ => std::array::from_fn(|j| index.wrapping_add(j as u8).wrapping_add(mode)),
    }
}

#[inline(never)]
pub fn reply(index: u8, mode: u8) -> Result<[u8; 32], Eip712Error> {
    use Eip712Error::*;
    match mode {
        0..=3 => Ok(digest(index, mode)),
        4 => Err(serde_json::from_str::<bool>("?").unwrap_err().into()),
        5 => Err(hex::decode("x").unwrap_err().into()),
        6 => Err(FailedToEncodeStruct),
        7 => Err(<[u8; 1]>::try_from(&[][..]).unwrap_err().into()),
        8 => Err(NestedEip712StructNotImplemented),
        9 => Err(Message(String::new())),
        10 => Err(Message(String::with_capacity(17))),
        11 => Err(Message("a\n\t\"\\π".into())),
        12 => Err(Message("z".repeat(257))),
        _ => unreachable!(),
    }
}

#[inline(never)]
pub fn curve(sig: &Signature, input: [u8; 32]) -> anyhow::Result<[u8; 20]> {
    assert!(sig.mode <= 3);
    assert_eq!(input, digest(sig.index, sig.mode));
    match sig.mode {
        0 => Ok([0; 20]),
        1 => Ok([255; 20]),
        2 => Ok(std::array::from_fn(|j| sig.index + j as u8)),
        _ => Err(anyhow::anyhow!("curve failure {}", sig.index)),
    }
}

#[inline(never)]
pub fn show(index: u8, mode: u8, result: anyhow::Result<[u8; 20]>) {
    match result {
        Ok(a) => println!("{index} {mode} ok {}", hex::encode(a)),
        Err(e) => println!("{index} {mode} err {}", hex::encode(e.to_string())),
    }
}
