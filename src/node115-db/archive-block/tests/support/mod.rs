// Hand-built MessagePack. All numeric payloads and hashes are synthetic.
pub fn bin(size: usize, byte: u8) -> Vec<u8> {
    let mut v = match size {
        0..=255 => vec![0xc4, size as u8],
        256 => vec![0xc5, 1, 0],
        _ => unreachable!(),
    };
    v.resize(v.len() + size, byte);
    v
}

pub fn header() -> Vec<u8> {
    let mut v = vec![0xdc, 0, 23];
    for (i, width) in [32, 32, 20, 32, 32, 32, 256, 32, 8, 8, 8, 8, 0, 32, 8]
        .into_iter()
        .enumerate()
    {
        v.extend(bin(width, i as u8 + 1));
    }
    v.extend([0xc0; 8]);
    v
}

pub fn transaction(kind: &str) -> Vec<u8> {
    let mut v = vec![0x81, 0xa0 + kind.len() as u8];
    v.extend(kind.as_bytes());
    v.push(match kind {
        "Legacy" => 0x97,
        "Eip2930" => 0x98,
        "Eip1559" => 0x99,
        "Eip4844" => 0x9b,
        "Eip7702" => 0x9a,
        _ => unreachable!(),
    });
    v.extend(bin(8, 1));
    v.extend(bin(8, 2));
    if matches!(kind, "Legacy" | "Eip2930") {
        v.extend(bin(16, 3));
        v.extend(bin(8, 4));
    } else {
        v.extend(bin(8, 4));
        v.extend(bin(16, 5));
        v.extend(bin(16, 6));
    }
    v.extend(bin(20, 7));
    v.extend(bin(32, 8));
    if kind != "Legacy" {
        v.push(0x90);
    }
    if kind == "Eip4844" {
        v.push(0x91);
        v.extend(bin(32, 9));
        v.extend(bin(16, 10));
    }
    if kind == "Eip7702" {
        v.push(0x90);
    }
    v.extend(bin(1, 11));
    v
}

pub fn block(txs: &[u8]) -> Vec<u8> {
    let mut v = b"\x81\xa7Reth115\x92\x92".to_vec();
    v.extend(bin(32, 0x42));
    v.extend(header());
    v.push(0x93);
    v.extend(txs);
    v.extend([0x90, 0xc0]);
    v
}

pub fn receipt() -> Vec<u8> {
    let mut v = b"\x94\xa7Eip1559\xc3\xcd\x01\x00\x91\x92".to_vec();
    v.extend(bin(20, 17));
    v.extend([0x92, 0x91]);
    v.extend(bin(32, 18));
    v.extend(bin(2, 19));
    v
}

pub fn archive() -> Vec<u8> {
    let mut signed = vec![0x91, 0x92, 0x93];
    signed.extend(bin(32, 1));
    signed.extend(bin(32, 2));
    signed.extend(bin(8, 0));
    signed.extend(transaction("Eip1559"));
    let mut v = vec![0x95];
    v.extend(block(&signed));
    v.push(0x91);
    v.extend(receipt());
    v.extend([0x91, 0x92]);
    v.extend(transaction("Legacy"));
    v.push(0xc0);
    v.push(0x81);
    v.extend(bin(20, 20));
    v.extend([0x91, 0x92, 0x92]);
    v.extend(bin(2, 21));
    v.extend(b"\x7f\x81\xa2Ok\x92\x05");
    v.extend(bin(3, 22));
    v.extend(bin(20, 23));
    v
}
