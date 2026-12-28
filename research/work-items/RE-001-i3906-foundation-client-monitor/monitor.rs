// Compiler probe appended to wave 24 ren.rs. Never execute the process model.
// In that probe Stopped, Stale and Changed are names for reason bytes 1, 2 and 3.
fn elapsed(started: NaiveDateTime) -> f64 {
    let delta = utc_now() - started;
    let t = span(delta).max(0.0);
    if t.is_finite() {
        t
    } else {
        0.0
    }
}

#[inline(never)]
pub fn monitor(mut commands: Vec<Entry>) -> ! {
    use chrono::Timelike;
    for cmd in &mut commands {
        assert!(cmd.child.is_none());
        cmd.start(Start::First);
    }
    loop {
        for cmd in &mut commands {
            if elapsed(cmd.started) > cmd.delay {
                note();
                let msg = format!("[{} {:?}]", cmd.name, cmd.args);
                let _ = (utc_now().date() - cmd.started.date()).num_days();
                drop(msg);
                cmd.start(Start::Changed);
                continue;
            }
            let now = utc_now();
            if (now.hour() * 60 + now.minute()) % 60 == 0 {
                continue;
            }
            for w in (cmd.hook)(now.date(), now.hour() as u8) {
                let e = elapsed(cmd.started);
                let mut limit = w.max_age_secs;
                if !cmd.stopped {
                    let x = limit * cmd.restarts.saturating_add(1).min(3) as f64;
                    limit = if x.is_normal() && x.is_sign_positive()
                        || x == 0.0
                        || (x.is_sign_positive() && x.is_subnormal())
                    {
                        x
                    } else {
                        0.0
                    };
                }
                if limit > e {
                    continue;
                }
                match w.place.age() {
                    Ok(age) if age > limit => {
                        note();
                        let _ = format!("[{} {:?}]", cmd.name, cmd.args);
                        cmd.start(Start::Stopped);
                        break;
                    }
                    Err(_error) => {
                        note();
                        let _ = format!("[{} {:?}]", cmd.name, cmd.args);
                        cmd.start(Start::Stale);
                        break;
                    }
                    _ => {}
                }
            }
        }
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}
