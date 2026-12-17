use super::*;

#[test]
fn accepted_trial_debit_can_still_count_as_zero_fee_volume() {
    // #115 0x3c15e9a..0x3c15ee5 truncates the scaled rate difference independently.
    // 0x448622e skips a zero trial, while 0x4486537 tests distribution only.
    for (notional, trial, distributed, zero_volume) in
        [(2047, 0, 0, 2047), (2048, 1, 0, 2048), (4096, 2, 1, 0)]
    {
        let (mut state, mut accounts, ctx) = setup();
        let request = two_users(&mut accounts, 1, [0, 2 * notional]);
        accounts.sub_accounts.default_rates = [0., 3. / 4096., 0., 0.];
        accounts.fees.templates.push([0., 1. / 4096., 0., 0.]);
        let mut gate = gate!(state, accounts);
        let mut raw = bytes(55);
        let strings = [
            (8, &b"0.000244140625"[..]),
            (0x20, b"0"),
            (0x38, b"0"),
            (0x50, b"0"),
        ];
        for (offset, text) in strings {
            put(&mut raw, offset + 16, text.len() as u64);
        }
        let action = ActionView {
            strings: &strings,
            ..ActionView::inline(&raw)
        };
        assert_eq!(
            gate.handle(action, A, &ctx, unexpected, |_| panic!("forwarded")),
            Ok(HandlerResult::<()>::Success)
        );
        let accepted = gate.accounts.sub_accounts.settings[&A];
        assert_eq!(accepted.rates[1], 1. / 4096.);
        assert_eq!(
            gate.accounts.weight_ledger.as_ref().unwrap().accounts[&A].base,
            10_000
        );
        assert_eq!(accepted.extra.unwrap().1[5], 3. / 4096.);
        assert_eq!(gate.accounts.vaults.aggregate, 0);

        let mut book = Netting::default();
        let mut effects = Exchange::default();
        gate.finish_child_netting(request, &ctx, &mut book, &mut effects)
            .unwrap();
        let debit = trial + distributed as u64;
        let expected = Fees {
            debit,
            trial,
            distribution: [0, distributed],
            ..Default::default()
        };
        let [fill] = effects.captured.as_slice() else {
            panic!("expected one fill")
        };
        assert_eq!(fill.notional, notional as u64);
        assert_eq!(fill.fees, [Some(expected), Some(Fees::default())]);
        let ledger = &gate.accounts.weight_ledger.as_ref().unwrap().accounts;
        assert_eq!(ledger[&A].base, 10_000 - notional - debit as i64);
        assert_eq!(gate.accounts.vaults.aggregate, -(trial as i64));
        assert_eq!(book.zero_fee_volume, zero_volume);
        assert_eq!(gate.accounts.sub_accounts.settings[&A], accepted);
    }
}
