//! Full proposal body with the category and nonce helpers included.
use action_wire::eip712::{ChainSelector, ProposalCategory};
use action_wire::user::{ContainerMode, DataMode, UserAction, UserSignedAction};

#[test]
fn proposal_matches_node_115_field_order_and_width_boundaries() {
    let log = include_str!(
        "../../../research/work-items/RE-005-node115-action-named-wire/gov-propose-call-order/target.log"
    );
    let mut checked = 0;
    for row in log.lines().filter(|line| line.starts_with("wire\t")) {
        let fields: Vec<_> = row.split('\t').collect();
        let mode = match fields[1] {
            "0" => ContainerMode::Array,
            "1" => ContainerMode::Map,
            _ => panic!("unknown mode"),
        };
        let tag: u8 = fields[2].parse().unwrap();
        let k: u8 = fields[3].parse().unwrap();
        let title = "T".repeat(fields[4].parse().unwrap());
        let description = "D".repeat(fields[5].parse().unwrap());
        let category = [
            ProposalCategory::Accelerated,
            ProposalCategory::Constitutional,
            ProposalCategory::Ecosystem,
            ProposalCategory::Electoral,
        ][usize::from(tag)];
        let proposal = UserSignedAction {
            signature_chain_id_le: std::array::from_fn(|i| if k == 0 { 0 } else { k + i as u8 }),
            chain: ChainSelector::from_byte((tag + k) % 4).unwrap(),
            action: UserAction::GovPropose {
                title: &title,
                description: &description,
                category,
                nonce: fields[6].parse().unwrap(),
            },
        };
        let hex = fields[7];
        let mut wire: Vec<_> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        assert_eq!(proposal.encode(mode, DataMode::Binary).unwrap(), wire);
        assert_eq!(UserSignedAction::decode_binary(&wire), Some(proposal));
        // Local reader controls. The serializer trace makes no decoder claim.
        let at = wire
            .windows(category.label().len())
            .position(|s| s == category.label().as_bytes())
            .unwrap();
        assert!(UserSignedAction::decode_binary(&wire[..at + category.label().len()]).is_none());
        wire[at] ^= 0x20;
        assert!(UserSignedAction::decode_binary(&wire).is_none());
        checked += 1;
    }
    assert_eq!(checked, 80);
}
