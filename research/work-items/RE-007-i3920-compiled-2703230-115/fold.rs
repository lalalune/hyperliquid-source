pub mod qtys {
    pub struct Qty(pub std::cell::Cell<u64>);
    impl Qty {
        #[inline]
        pub fn add(&self, o: u64) {
            let x = self.0.get();
            self.0.set(match x.checked_add(o) {
                Some(v) => v,
                None => {
                    ev::overflow(0);
                    x.saturating_add(o)
                }
            })
        }
    }
}

pub mod fees {
    use super::*;
    pub fn fill_fee(f: &Fill) -> u64 {
        let h = if f.flag == 0 { &f.a } else { &f.b };
        match h.fee {
            Fee::Yes(v) => v,
            _ => 0,
        }
    }
    pub fn sum(fills: &[Fill], t: &qtys::Qty) {
        for f in fills {
            t.add(fill_fee(f));
        }
    }
}

pub mod clearinghouses {
    use super::*;
    #[inline(never)]
    pub fn run(
        state: &State,
        orders: Vec<Order>,
        user: &Address,
        extra: &Option<Extra>,
        opt: &Option<u32>,
        total: &qtys::Qty,
    ) -> Vec<Result<R, Error>> {
        orders
            .into_iter()
            .enumerate()
            .map(|(i, order)| {
                let flag = order.kind.a == Side::A && order.kind.c == 2;
                let r = engine::handle(
                    state,
                    Action {
                        user: &{ *user },
                        extra: extra.clone(),
                        opt: &{ *opt },
                        i: &i,
                        order,
                        fills: Vec::new(),
                    },
                );
                let out = match r {
                    Ok(done) => {
                        fees::sum(&done.fills, total);
                        if let Some(v) = *opt {
                            if done.flag {
                                total.add(fee2(
                                    state,
                                    v,
                                    order.time,
                                    *user,
                                    done.v,
                                    &Small {
                                        head: order.head,
                                        x20: order.x20,
                                        flag,
                                    },
                                ));
                            }
                        }
                        let block = state
                            .blocks
                            .get((order.time / 10000) as usize)
                            .ok_or(Error::E342)
                            .unwrap();
                        engine::settle(&done, block)
                    }
                    Err(e) => return Err(e),
                };
                Ok(out)
            })
            .collect()
    }
    #[inline(never)]
    pub fn drain(v: Vec<Done>) {
        v.into_iter().for_each(|d| drop(bb(d)))
    }
}
