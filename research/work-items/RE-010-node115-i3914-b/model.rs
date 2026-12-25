// Independent event model for the ordinary route, up to the first update.
// Columns are chain, table fixture, resolution, membership, counts, state.
fn main() {
    for chain in [2, 3] {
        for table in 0..6 {
            for resolved in [false, true] {
                for eligible in [false, true] {
                    for counts in [
                        [0, 0],
                        [2199, 2199],
                        [2200, 2199],
                        [2199, 2200],
                        [2200, 2200],
                    ] {
                        for state in 0..4 {
                            let listed = matches!(table, 2 | 4 | 5);
                            let mut events = vec![if chain == 3 { "A" } else { "B" }];
                            if !listed && !resolved {
                                events.push("reject");
                            } else {
                                events.push("tracker");
                                for (i, present) in [resolved, listed].into_iter().enumerate() {
                                    if !present {
                                        continue;
                                    }
                                    events.push(["long", "short"][i]);
                                    if i == 0 && !eligible {
                                        continue;
                                    }
                                    events.push(["count32", "count20"][i]);
                                    if counts[i] >= 2200 {
                                        continue;
                                    }
                                    events.push("entry");
                                    if state != 3 {
                                        events.push("before");
                                    }
                                    events.push(["insert32", "insert20"][i]);
                                    if state < 2 {
                                        events.push("after");
                                    }
                                    events.push(if state == 1 { "promote" } else { "skip" });
                                    break;
                                }
                            }
                            println!("{}", events.join(" "));
                        }
                    }
                }
            }
        }
    }
}
