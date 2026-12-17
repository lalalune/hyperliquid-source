        let key = format!("compute_{access}/{action}");
        let primary = match &primary {
            Some(m) => threshold(m, &key).copied(),
            None => None,
        }
        .unwrap_or(0.02);
        let default = match access {
            Access::Read => 0.5,
            Access::Write => 0.25,
        };
        let secondary = match &secondary {
            Some(m) => threshold(m, &key).copied(),
            None => None,
        }
        .unwrap_or(default);
