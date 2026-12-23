use lib::{
    config::{read_config, write_config},
    error::{Error, Result},
    vault_repo::vault_cache_dir,
};

/// Forget a vault on this device: drop it from the config, delete its local
/// cache and any unlocked key held by the agent. Remote data and membership
/// are untouched.
pub async fn run(name: Option<String>, yes: bool) -> Result<()> {
    let mut config = read_config().await?.ok_or(Error::NoConfig)?;
    if config.vaults.is_empty() {
        return Err(Error::NoVaults);
    }

    let idx = match name {
        Some(name) => {
            let matches: Vec<usize> = config
                .vaults
                .iter()
                .enumerate()
                .filter(|(_, v)| v.name == name)
                .map(|(i, _)| i)
                .collect();
            match matches.as_slice() {
                [i] => *i,
                [] => {
                    let known: Vec<_> = config.vaults.iter().map(|v| v.name.as_str()).collect();
                    return Err(Error::Other(format!(
                        "no vault named '{name}' (vaults: {})",
                        known.join(", ")
                    )));
                }
                _ => pick(&config.vaults, &matches, "Several vaults share that name; pick one")?,
            }
        }
        None if config.vaults.len() == 1 => 0,
        None => {
            let all: Vec<usize> = (0..config.vaults.len()).collect();
            pick(&config.vaults, &all, "Select vault to remove")?
        }
    };

    let vault = &config.vaults[idx];
    // Validate before touching anything, so a bad id can't leave a half-removed vault.
    let cache = vault_cache_dir(&vault.id)?;

    if !yes {
        use std::io::IsTerminal;
        if !std::io::stdin().is_terminal() {
            return Err(Error::Other(
                "confirmation needs a terminal; pass --yes to remove without prompting".into(),
            ));
        }
        println!("This removes '{}' from this device only:", vault.name);
        println!("  - its entry in your envi config");
        println!("  - its local cache");
        println!("  - its unlocked key in the agent");
        println!("You stay a member and the vault's data stays in remote storage.");
        println!("To get it back, run `envi setup` with an invite (or the storage settings) and your passphrase.");
        println!("To remove yourself from the vault, ask another member to remove you in the TUI.");
        let confirmed = dialoguer::Confirm::new()
            .with_prompt(format!("Remove '{}' from this device?", vault.name))
            .default(false)
            .interact()
            .map_err(|e| Error::Other(e.to_string()))?;
        if !confirmed {
            println!("cancelled");
            return Ok(());
        }
    }

    let vault = config.vaults.remove(idx);
    write_config(&config).await?;
    println!("removed '{}' from config", vault.name);

    if cache.exists() {
        std::fs::remove_dir_all(&cache)
            .map_err(|e| Error::Other(format!("failed to remove cache {}: {e}", cache.display())))?;
        println!("cache cleared");
    }

    if let Some(client) = crate::agent::AgentClient::connect() {
        if client.forget_vault(&vault.id) {
            println!("unlocked key dropped from agent");
        } else {
            // Older agent without per-vault forget: stopping it clears all keys.
            client.kill();
            println!("agent stopped (other vaults will ask for the passphrase again)");
        }
    }

    println!("vault '{}' removed from this device", vault.name);
    Ok(())
}

fn pick(vaults: &[lib::config::VaultConfig], candidates: &[usize], prompt: &str) -> Result<usize> {
    let labels: Vec<String> = candidates
        .iter()
        .map(|&i| format!("{} ({})", vaults[i].name, vaults[i].id))
        .collect();
    let choice = dialoguer::Select::new()
        .with_prompt(prompt)
        .items(&labels)
        .default(0)
        .interact()
        .map_err(|e| Error::Other(e.to_string()))?;
    Ok(candidates[choice])
}
