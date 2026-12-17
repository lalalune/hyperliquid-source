use node115_replica_response_json::entry::{write_entry, ActionResult, Entry};

const VECTORS: &str = include_str!(
    "../../../research/work-items/RE-010-node115-order-cancel-replies/json-vectors.tsv"
);

fn encode(result: ActionResult<'_>) -> String {
    let mut out = Vec::new();
    write_entry(&mut out, &Entry { user: None, result }).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn creation_entries_match_emulated_results() {
    let vault = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff, 0x0a, 0x0b, 0x0c, 0x0d,
    ];
    let mut account = [0; 20];
    account[19] = 1;
    for (name, result) in [
        ("create_vault", ActionResult::CreateVault(vault)),
        (
            "create_sub_account",
            ActionResult::CreateSubAccount(account),
        ),
    ] {
        let (_, expected) = VECTORS
            .lines()
            .filter_map(|line| line.split_once('\t'))
            .find(|(key, _)| *key == name)
            .unwrap();
        assert_eq!(
            encode(result),
            format!(r#"{{"user":null,"res":{expected}}}"#)
        );
    }
}

#[test]
fn creation_label_is_independent_of_address() {
    let address = [0; 20];
    for (kind, result) in [
        ("createVault", ActionResult::CreateVault(address)),
        ("createSubAccount", ActionResult::CreateSubAccount(address)),
    ] {
        let expected = format!(
            r#"{{"user":null,"res":{{"status":"ok","response":{{"type":"{kind}","data":"0x0000000000000000000000000000000000000000"}}}}}}"#
        );
        assert_eq!(encode(result), expected);
    }
}
