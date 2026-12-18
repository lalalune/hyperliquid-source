#[inline(never)]
pub fn sweep(state: &mut State, ctx: &Context, events: &mut Vec<Event>) {
    let pending: Vec<_> = state
        .triggers
        .iter()
        .flat_map(|(&user, store)| store.iter().map(move |(&id, _)| (user, id)))
        .chain(
            state
                .running
                .iter()
                .flat_map(|(&user, store)| store.iter().map(move |(&id, _)| (user, id))),
        )
        .collect();
    for (user, id) in pending {
        signal(state, &user, id, Reason::Cancel, ctx, events);
    }
    state.prefix[2] = 0;
}
