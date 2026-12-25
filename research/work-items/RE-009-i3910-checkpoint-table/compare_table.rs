// Integration projection for the unmodified public table API.
#![forbid(unsafe_code)]
use node115_abci::lt_hash::LtHash;
use node115_checkpoint_hash::rebuild_table;
use node115_db::db_hub::DbKind;
use revm_bytecode::primitives::hex;

fn main() {
    println!("label\ttable\telements\tequal\tfirst32");
    for line in include_str!("vectors.tsv").lines().skip(1) {
        let parts: Vec<_> = line.split('\t').collect();
        let (label, table) = (parts[0], parts[1]);
        let kind = match table {
            "Ea" => DbKind::EvmStateAccounts,
            "Ec" => DbKind::EvmStateContracts,
            _ => unreachable!(),
        };
        let key = kind.prefixed_key(&hex::decode(parts[2]).unwrap());
        let row = hex::decode(parts[3]).unwrap();
        let mut want = LtHash::new();
        if parts[4] != "-" {
            want.mix_in(&hex::decode(parts[4]).unwrap());
        }
        let actual = rebuild_table(kind, [Ok::<_, ()>((key, row))], 1, LtHash::new()).unwrap();
        let first = hex::encode(&actual.to_record_bytes()[..32]);
        let same = actual.to_record_bytes() == want.to_record_bytes();
        println!("{label}\t{table}\t{}\t{same}\t{first}", actual.n_elements);
    }
}
