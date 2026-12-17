use bridge::{Bridge2State, BridgeMachineError, ValidatorSetSnapshot, BRIDGE2_MAINNET_ADDRESS};
use global_constants::ChainName;

#[test]
fn withdrawal_recovery_before_membership() {
    let mut state = Bridge2State::new(ChainName::Mainnet, BRIDGE2_MAINNET_ADDRESS);
    let validators = ValidatorSetSnapshot {
        epoch: 7,
        validators: vec![],
    };
    let signer = [0x52; 20];
    let before = state.clone();
    let mut run = |amount, reply, calls| {
        let mut seen = 0;
        let error = state
            .sign_withdrawal(
                signer,
                [1; 20],
                [2; 20],
                amount,
                7,
                [3; 65],
                &validators,
                |_, _| {
                    seen += 1;
                    reply
                },
            )
            .unwrap_err();
        assert_eq!(state, before);
        assert_eq!(seen, calls);
        error
    };
    // Frozen from the unsigned compare and error stores in 0x44d7210.
    let limit = 0x0ccc_cccc_cccc_cccc;
    assert_eq!(run(limit, None, 0).discriminant(), Some(0x154));
    assert_eq!(run(limit - 1, None, 1).discriminant(), Some(0x7e));
    for bit in 0..160 {
        let mut other = signer;
        other[bit / 8] ^= 1 << (bit % 8);
        assert_eq!(run(0, Some(other), 1).discriminant(), Some(0x12e));
    }
    assert_eq!(
        run(0, Some(signer), 1),
        BridgeMachineError::UnknownValidator(signer)
    );
}
