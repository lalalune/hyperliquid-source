use evm::address_reads::{
    execute_vault_precompile,
    vault_rows::{InvalidVaultNode, VaultRows},
};
use evm::ReadPrecompileOutput;
use std::collections::{BTreeMap, VecDeque};

fn key(n: u8) -> [u8; 20] {
    let mut k = [0x81; 20];
    k[19] = n;
    k
}

fn node(keys: &[u8], children: &[u64]) -> Vec<u8> {
    let mut bytes = vec![0; 2256 + 8 * children.len()];
    bytes[2254..2256].copy_from_slice(&(keys.len() as u16).to_le_bytes());
    for (i, &k) in keys.iter().enumerate() {
        bytes[2032 + i * 20..2052 + i * 20].copy_from_slice(&key(k));
        bytes[8 + 184 * i..192 + 184 * i].fill(k);
    }
    for (dst, id) in bytes[2256..].chunks_exact_mut(8).zip(children) {
        dst.copy_from_slice(&id.to_le_bytes());
    }
    bytes
}

fn check(rows: VaultRows) {
    for k in 0..=48 {
        let mut input = [0; 64];
        input[12..32].fill(42);
        input[44..].copy_from_slice(&key(k));
        let output = execute_vault_precompile(
            &input,
            5224,
            |v| rows.lookup(v).unwrap(),
            |row, user| {
                assert_eq!(user, &[42; 20]);
                assert_eq!(**row, [k; 184]);
                row[0] as u64
            },
            |row, user| {
                assert_eq!(user, &[42; 20]);
                ((1970 << 13) | 32, row[183] as u32, 0)
            },
            |tag, v| {
                assert_eq!((tag, *v), (7, key(k)));
                Err("missing".into())
            },
        );
        let expected = if k % 2 == 0 || k == 47 {
            ReadPrecompileOutput::Error("missing".into())
        } else {
            let mut bytes = vec![0; 64];
            bytes[31] = k;
            bytes[56..].copy_from_slice(&(86_400_000 + 1000 * k as u64).to_be_bytes());
            ReadPrecompileOutput::Ok {
                gas_used: 5224,
                bytes,
            }
        };
        assert_eq!(output, expected);
    }
}

#[test]
fn all_twelve_edges_internal_hits_and_wrapped_rows() {
    let root = node(
        &(3..=43).step_by(4).collect::<Vec<_>>(),
        &(1..=12).collect::<Vec<_>>(),
    );
    let leaves: Vec<_> = (0..12).map(|i| node(&[1 + 4 * i], &[])).collect();
    let mut nodes = BTreeMap::from([(99, root.as_slice())]);
    for (i, leaf) in leaves.iter().enumerate() {
        nodes.insert(i as u64 + 1, leaf.as_slice());
    }
    check(VaultRows::Tree {
        root: 99,
        height: 1,
        nodes: &nodes,
    });
    let mut deque = VecDeque::with_capacity(23);
    for i in 0..23 {
        let k = 2 * i + 1;
        let mut row = [k; 208];
        row[..20].copy_from_slice(&key(k));
        row[20..24].fill(255);
        deque.push_back(row);
    }
    for _ in 0..23 {
        check(VaultRows::Deque(&deque));
        let first = deque.pop_front().unwrap();
        deque.push_back(first);
        for (i, row) in deque.iter_mut().enumerate() {
            let k = 2 * i as u8 + 1;
            row[19] = k;
            row[24..].fill(k);
        }
    }
}

#[test]
fn distinguish_null_root_leaf_miss_and_bad_snapshots() {
    let lookup = |root, height, bytes: &[u8]| {
        let nodes = BTreeMap::from([(1, bytes)]);
        VaultRows::Tree {
            root,
            height,
            nodes: &nodes,
        }
        .lookup(&key(9))
        .map(|r| r.copied())
    };
    assert_eq!(lookup(0, 2, &[]), Ok(None));
    assert_eq!(lookup(1, 0, &node(&[], &[])), Ok(None));
    let mut malformed = node(&[], &[]);
    malformed[2254] = 12;
    for bad in [
        &malformed[..],
        &malformed[..2255],
        &node(&[], &[]),
        &node(&[], &[1]),
    ] {
        assert_eq!(lookup(1, u64::MAX, bad), Err(InvalidVaultNode(1)));
    }
    assert_eq!(lookup(1, 1, &node(&[], &[0])), Err(InvalidVaultNode(0)));
}
