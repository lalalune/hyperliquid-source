// Independent offline oracle for the normal return stores. Only reads the ELF.
use action_wire::{
    eip712::ChainSelector,
    user::{MultiSigPayload, UserSignedAction},
    ActionContext,
};
use std::{fs::File, os::unix::fs::FileExt};

fn operand<const N: usize>(elf: &File, va: u64, opcode: &[u8]) -> [u8; N] {
    let mut prefix = vec![0; opcode.len()];
    let offset = va - 0x1000; // .text only
    elf.read_exact_at(&mut prefix, offset).unwrap();
    assert_eq!(prefix, opcode, "opcode at {va:#x}");
    let mut data = [0; N];
    elf.read_exact_at(&mut data, offset + opcode.len() as u64)
        .unwrap();
    data
}

#[test]
fn producer_to_dispatcher() {
    let elf = File::open("artifacts/node/115/hl-node").unwrap();
    let byte = |va, opcode: &[u8]| operand::<1>(&elf, va, opcode)[0];
    let producer = |va| byte(va, &[0xc6, 3]);
    let tags = [
        producer(0x1536efc),
        producer(0x1536f1d),
        producer(0x46e5c51),
    ];
    assert_eq!(tags, [0, 1, 1]);
    let failure = byte(0x44f5858, &[0x80, 0x7c, 0x24, 0x18]);
    assert_eq!(failure, tags[1]);
    let marker = byte(0x44f58a7, &[0xc6, 0x43, 2]);
    assert_eq!(marker, byte(0x3703e90, &[0x80, 0x3e]));
    let ok = operand::<2>(&elf, 0x3703ea3, &[0x66, 0xc7, 7]);
    assert_eq!(ok, operand(&elf, 0x44f58cf, &[0x66, 0xb9]));
    assert_eq!(
        u16::from_le_bytes(ok) as u32,
        u32::from_le_bytes(operand(&elf, 0x36c33f0, &[0x3d]))
    );
    let err = operand::<2>(&elf, 0x44f586b, &[0x66, 0xb9]);
    let signer_at = byte(0x3703e9f, &[0x0f, 0x11, 0x47]) as usize;
    let word_at = byte(0x44f5867, &[0x48, 0x89, 0x4b]) as usize;
    assert_eq!(word_at, byte(0x1536f19, &[0x48, 0x89, 0x43]) as usize);
    assert_eq!(word_at, byte(0x46e5c4d, &[0x48, 0x89, 0x43]) as usize);
    println!("producer tags {tags:?}, marker {marker}, signer +{signer_at}, error +{word_at}");

    let rows =
        std::fs::read_to_string("research/work-items/RE-005-node115-action-signing/actions.tsv")
            .unwrap();
    let mut count = 0;
    for row in rows.lines().filter(|r| r.starts_with("50\t")) {
        let mut fields = row.split('\t').skip(1);
        let case: u8 = fields.next().unwrap().parse().unwrap();
        assert_eq!(case, count);
        let hex = fields.next().unwrap();
        let wire: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        let vote = UserSignedAction::decode_binary(&wire).unwrap();
        let ctx = ActionContext {
            chain: ChainSelector::from_byte(case % 4).unwrap(),
            nonce: 0x0123456789abcdef,
            vault_address: None,
            expires_after: None,
        };
        let payload = MultiSigPayload {
            payload_multi_sig_user: [0x81; 20],
            outer_signer: [0x7f; 20],
        };
        for (path, tag) in tags.into_iter().enumerate() {
            let mut reply = std::array::from_fn(|i| (i * 9 + path) as u8);
            reply[0] = tag;
            let projection = vote
                .project_gov_vote_multisig(&ctx, payload, |record| {
                    assert!(record[..32].iter().copied().eq(1..=32));
                    assert!(record[32..64].iter().copied().eq(0..32));
                    assert_eq!(
                        &record[64..72],
                        &[0xef, 0xcd, 0xab, 0x89, 0x67, 0x45, 0x23, 0x01]
                    );
                    assert_eq!(record[72..92], [0x81; 20]);
                    assert_eq!(record[92..112], [0x7f; 20]);
                    assert_eq!(record[112..], [case % 4, case % 3]);
                    reply
                })
                .unwrap();
            let mut got = [0xa5; 22];
            projection.write_dispatch(&mut got);
            let mut expected = [0xa5; 22];
            if path == 0 {
                expected[..2].copy_from_slice(&ok);
                expected[signer_at..].copy_from_slice(&reply[1..]);
            } else {
                expected[..2].copy_from_slice(&err);
                expected[word_at..word_at + 8].copy_from_slice(&reply[word_at..word_at + 8]);
            }
            assert_eq!(got, expected);
        }
        count += 1;
    }
    assert_eq!(count, 5);
    println!("{count} wire fixtures x 3 return sites passed");
}
