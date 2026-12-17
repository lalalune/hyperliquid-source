        let key = format!("compute_{access}/{action}");
        let primary = primary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(0.02);
        let default = match access {
            Access::Write => 0.25,
            Access::Read => 0.5,
        };
        let secondary = secondary
            .as_ref()
            .and_then(|m| threshold(m, &key))
            .copied()
            .unwrap_or(default);
