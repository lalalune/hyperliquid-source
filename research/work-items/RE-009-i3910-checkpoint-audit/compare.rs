// Original application, proposed application, and two earlier matched readers.
#![forbid(unsafe_code)]
#![allow(unused_imports, dead_code)]
mod account;
mod after;
mod before;
mod contract {
    include!("contract.rs");
    pub(crate) fn read(key: &[u8], row: &[u8]) -> Option<Vec<u8>> {
        let mut de = rmp_serde::Deserializer::from_read_ref(row);
        de.set_max_depth(32);
        let code = StoredCode::deserialize(&mut de).ok()?;
        Some(contract_element(&B256::from_slice(key), &code))
    }
}

fn account_bytes(key: &[u8], row: &[u8]) -> Option<Vec<u8>> {
    let a = account::read_account(row).ok()?;
    Some(
        [
            key,
            &a.balance.to_be_bytes::<32>(),
            &a.nonce.to_be_bytes(),
            a.code_hash.as_slice(),
        ]
        .concat(),
    )
}

fn present(x: Option<Vec<u8>>) -> String {
    x.map(alloy_primitives::hex::encode)
        .unwrap_or_else(|| "-".into())
}

fn main() {
    println!("label\ttable\tbefore\tafter\ttyped");
    for line in include_str!("vectors.tsv").lines().skip(1) {
        let fields: Vec<_> = line.split('\t').collect();
        let (id, table) = (fields[0], fields[1]);
        let k = alloy_primitives::hex::decode(fields[2]).unwrap();
        let v = alloy_primitives::hex::decode(fields[3]).unwrap();
        let (a, b, c) = match table {
            "Ea" => (
                before::encode_account_row(&k, &v),
                after::encode_account_row(&k, &v),
                account_bytes(&k, &v),
            ),
            "Ec" => (
                before::encode_contract_row(&k, &v),
                after::encode_contract_row(&k, &v),
                contract::read(&k, &v),
            ),
            _ => unreachable!(),
        };
        println!(
            "{id}\t{table}\t{}\t{}\t{}",
            present(a),
            present(b),
            present(c)
        );
    }
}
