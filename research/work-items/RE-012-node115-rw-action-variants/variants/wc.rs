        let key = format!("compute_{access}/{action}");
        let lookup = |limits: &Option<Limits>| limits.as_ref().and_then(|m| threshold(m, &key)).copied();
        let primary = lookup(&primary).unwrap_or(0.02);
        let default = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        let secondary = lookup(&secondary).unwrap_or(default);
