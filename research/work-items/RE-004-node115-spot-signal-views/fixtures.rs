#[cfg(test)]
fn remove(s: &mut State, user: Address, key: u64) -> Result<Removed, Failure> {
    assert_eq!(user, [7; 20]);
    let request = Request {
        pair: s[1] as usize,
        lots: 325,
        seconds: 119.99975,
        price: s[2],
        reduce: false,
        random: true,
        side: true,
    };
    match s[0] {
        0 => Ok(Removed::Trigger(Trigger {
            level: 12500,
            above: true,
            request,
            time: key,
            user: [11; 20],
        })),
        1 => Ok(Removed::Running(Running {
            request,
            time: key,
            executed: 150,
            notional: 275000000,
            rest: [0; 20],
            user: [12; 20],
        })),
        _ => Err(Failure([0; 7])),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[no_mangle]
    fn lookup(outcomes: &u64, token: usize) -> Result<Option<(u64, bool)>, Error> {
        assert_eq!(token, 0);
        Ok((*outcomes == 1).then_some((73, true)))
    }
    fn context() -> Context {
        let mut tokens = vec![[0; 344]; 2];
        tokens[0][72] = 2;
        tokens[1][73] = 5;
        Context {
            pad: [0; 12],
            time: [u32::MAX, 0, 5],
            rest: [0; 9],
            meta: Meta {
                pairs: vec![[0, 1, 0, 0]; 2],
                tokens,
                rest: [0; 3],
                outcomes: 0,
            },
        }
    }
    #[test]
    fn layout() {
        use std::mem::{offset_of, size_of};
        assert_eq!(size_of::<Event>(), 712);
        assert_eq!(size_of::<Detail>(), 144);
        assert_eq!(offset_of!(Detail, reason), 120);
        assert_eq!(size_of::<Removed>(), 112);
        assert_eq!(size_of::<Result<Removed, Failure>>(), 128);
        assert_eq!(offset_of!(Context, time), 96);
        assert_eq!(offset_of!(Context, meta), 144);
    }
    #[test]
    fn both_views() {
        let mut ctx = context();
        let mut out = vec![];
        for i in 0..18 {
            let mut state = [0; 100];
            state[0] = i % 2;
            state[1] = (i / 2) % 2;
            state[2] = if i % 3 == 0 { 0 } else { 6250 };
            ctx.meta.outcomes = (i / 4) % 2;
            let id = u64::MAX - i;
            signal(
                &mut state,
                &[7; 20],
                id,
                Reason::Text(id.to_string()),
                &ctx,
                &mut out,
            );
            assert_eq!(out.len(), i as usize + 1);
            let Event::Signal {
                detail,
                key,
                time,
                user,
            } = out.last().unwrap()
            else {
                panic!()
            };
            let Reason::Text(text) = &detail.reason else {
                panic!()
            };
            assert_eq!(text, &id.to_string());
            assert_eq!((*key, *time, *user), (id, ctx.time, [7; 20]));
            let view = &detail.view;
            assert_eq!(view.time, id);
            assert_eq!(view.minutes, 2);
            assert_eq!(view.size, 3.25);
            assert!(view.side && view.random && !view.reduce);
            assert_eq!(view.limit, (i % 3 != 0).then_some(6.25));
            let expected = match (ctx.meta.outcomes, state[1]) {
                (1, _) => "#731",
                (_, 1) => "@1",
                _ => "PURR/USDC",
            };
            assert_eq!(view.key, expected.as_bytes());
            if i % 2 == 0 {
                assert_eq!(view.user, [11; 20]);
                assert_eq!(
                    (view.done, view.usd, view.trigger),
                    (0., 0., Some((12.5, true)))
                );
            } else {
                assert_eq!(view.user, [12; 20]);
                assert_eq!((view.done, view.usd, view.trigger), (1.5, 2.75, None));
            }
        }
    }
    #[test]
    fn failure_skips_invalid_pair() {
        let mut out = vec![];
        for reason in [Reason::Empty, Reason::Cancel, Reason::Text("error".into())] {
            signal(
                &mut [u64::MAX; 100],
                &[7; 20],
                0,
                reason,
                &context(),
                &mut out,
            );
            assert_eq!(out.capacity(), 0);
        }
    }
}
