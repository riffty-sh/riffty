use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use clap::{Args, Subcommand};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

#[derive(Debug, Args)]
pub struct ModelsArgs {
    #[command(subcommand)]
    pub command: ModelsSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ModelsSubcommand {
    /// List configured & curated models with masked key status (`READY` | `NO_KEY`)
    List {
        /// Show only models that already have a configured key
        #[arg(long)]
        ready: bool,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// Search models by name, alias, or provider
    Search {
        /// Search keyword (e.g. nvidia, nemotron, gemini)
        query: String,
        /// Show only models that already have a configured key
        #[arg(long)]
        ready: bool,
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
    /// Select a model interactively (or via flags) and save its key in 0600 ~/.riffty/secrets.json
    Add {
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        model: Option<String>,
        #[arg(long)]
        alias: Option<String>,
        /// Read API key from stdin (non-interactive)
        #[arg(long)]
        key_stdin: bool,
        /// Do not set as the active model
        #[arg(long)]
        no_activate: bool,
    },
    /// Switch the active model by ID or alias (syncs ~/.riffty/cli.json)
    Use {
        /// Model ID or alias (e.g. nemotron-super)
        selector: String,
    },
    /// Show the currently active model and key status
    Active {
        /// Emit JSON output
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Args)]
pub struct ConfigArgs {
    #[command(subcommand)]
    pub command: ConfigSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum ConfigSubcommand {
    /// Write starter `~/.riffty/cli.yml` (or `<repo>/.riffty/cli.yml`) with per-command defaults
    Init {
        /// Optional repository directory to write `<repo>/.riffty/cli.yml`
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Overwrite existing config file
        #[arg(long)]
        force: bool,
    },
    /// Set a default path or preference in `~/.riffty/cli.yml` (or `<repo>/.riffty/cli.yml`)
    /// Examples: `riffty config set check.rules ./rules`, `riffty config set prove.repo ./app`, `riffty config set defaults.offline true`
    Set {
        /// Dotted key (`defaults.<k>`, `<subcommand>.<k>` e.g. `check.rules`, `verify.repo`, `prove.repro_cmd`, or full `riffty-rsi.discover.max_candidates`)
        key: String,
        /// Value to store (booleans `true`/`false` and integers are auto-typed)
        value: String,
        /// Optional repository directory to update `<repo>/.riffty/cli.yml` instead of global `~/.riffty/cli.yml`
        #[arg(long)]
        repo: Option<PathBuf>,
    },
    /// Show the effective merged `cli.yml` configuration (global + repo-local)
    Show {
        /// Optional repository directory to include `<repo>/.riffty/cli.yml`
        #[arg(long)]
        repo: Option<PathBuf>,
        /// Emit JSON instead of YAML
        #[arg(long)]
        json: bool,
    },
}

struct CuratedModel {
    alias: &'static str,
    provider: &'static str,
    model: &'static str,
    api_key_env: &'static str,
    description: &'static str,
}

const CURATED_MODELS: &[CuratedModel] = &[
    CuratedModel {
        alias: "nemotron-3-ultra-free",
        provider: "openrouter",
        model: "nvidia/nemotron-3-ultra-550b-a55b:free",
        api_key_env: "OPENROUTER_API_KEY",
        description: "NVIDIA Nemotron 3 Ultra 550B (A55B) Free via OpenRouter (Recommended)",
    },
    CuratedModel {
        alias: "nemotron-super",
        provider: "openrouter",
        model: "nvidia/llama-3.3-nemotron-super-49b-v1",
        api_key_env: "OPENROUTER_API_KEY",
        description: "NVIDIA Llama 3.3 Nemotron Super 49B via OpenRouter (Recommended)",
    },
    CuratedModel {
        alias: "nemotron-ultra",
        provider: "openrouter",
        model: "nvidia/llama-3.1-nemotron-ultra-253b-v1",
        api_key_env: "OPENROUTER_API_KEY",
        description: "NVIDIA Llama 3.1 Nemotron Ultra 253B via OpenRouter",
    },
    CuratedModel {
        alias: "nemotron-nano-free",
        provider: "openrouter",
        model: "nvidia/nemotron-3-nano-30b-a3b:free",
        api_key_env: "OPENROUTER_API_KEY",
        description: "NVIDIA Nemotron Nano Free Tier via OpenRouter",
    },
    CuratedModel {
        alias: "openrouter-gemini-flash",
        provider: "openrouter",
        model: "google/gemini-2.5-flash",
        api_key_env: "OPENROUTER_API_KEY",
        description: "Google Gemini 2.5 Flash via OpenRouter (Fast fallback)",
    },
    CuratedModel {
        alias: "gemini-flash",
        provider: "gemini",
        model: "gemini-2.5-flash",
        api_key_env: "GEMINI_API_KEY",
        description: "Google Gemini Developer API (Direct)",
    },
    CuratedModel {
        alias: "openai-4.1-mini",
        provider: "openai",
        model: "gpt-4.1-mini",
        api_key_env: "OPENAI_API_KEY",
        description: "OpenAI GPT-4.1 Mini (Direct)",
    },
];

#[derive(Debug, Clone, Serialize, Deserialize)]
struct StoredModelEntry {
    provider: String,
    model: String,
    alias: String,
    api_key_env: String,
    api_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SecretsRegistry {
    schema_version: String,
    active_model: Option<String>,
    models: BTreeMap<String, StoredModelEntry>,
}

impl Default for SecretsRegistry {
    fn default() -> Self {
        Self {
            schema_version: "riffty-model-keys.v1".to_string(),
            active_model: None,
            models: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct ModelView {
    model: String,
    alias: String,
    provider: String,
    api_key_env: String,
    ready: bool,
    key_source: String,
    masked_key: String,
    active: bool,
    description: String,
}

pub fn mask_secret(secret: &str) -> String {
    let s = secret.trim();
    if s.is_empty() {
        return "(none)".to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= 8 {
        return "****".to_string();
    }
    let head: String = chars[..6].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}...{tail}")
}

fn default_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn secrets_path(home: &Path) -> PathBuf {
    home.join(".riffty").join("secrets.json")
}

fn cli_yml_path(home: &Path) -> PathBuf {
    home.join(".riffty").join("cli.yml")
}

fn find_cli_config_in_dir(dir: &Path) -> Option<PathBuf> {
    for name in ["cli.yml", "cli.yaml", "cli.json"] {
        let p = dir.join(".riffty").join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn load_cli_config_file(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if ext == "yml" || ext == "yaml" {
        serde_yaml_ng::from_str::<Value>(&raw).ok()
    } else {
        serde_json::from_str::<Value>(&raw).ok()
    }
}

fn save_cli_config_yml(path: &Path, val: &Value) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let yaml = serde_yaml_ng::to_string(val)
        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
    fs::write(path, yaml)
}

pub fn load_cli_command_defaults(
    cmd_key: &str,
    repo_root: Option<&Path>,
) -> serde_json::Map<String, Value> {
    load_cli_command_defaults_with_home(cmd_key, repo_root, &default_home())
}

pub fn load_cli_command_defaults_with_home(
    cmd_key: &str,
    repo_root: Option<&Path>,
    home: &Path,
) -> serde_json::Map<String, Value> {
    let mut merged = serde_json::Map::new();
    let mut layers: Vec<Value> = Vec::new();
    if let Some(global_path) = find_cli_config_in_dir(home)
        && let Some(v) = load_cli_config_file(&global_path)
    {
        layers.push(v);
    }
    let repo_dir = repo_root
        .map(PathBuf::from)
        .or_else(|| std::env::current_dir().ok());
    if let Some(rd) = repo_dir
        && let Some(local_path) = find_cli_config_in_dir(&rd)
        && let Some(v) = load_cli_config_file(&local_path)
    {
        layers.push(v);
    }
    for layer in layers {
        if let Some(defs) = layer.get("defaults").and_then(|v| v.as_object()) {
            for (k, v) in defs {
                merged.insert(k.clone(), v.clone());
            }
        }
        if let Some(cmd_obj) = layer
            .get("commands")
            .and_then(|c| c.get(cmd_key))
            .and_then(|v| v.as_object())
        {
            for (k, v) in cmd_obj {
                merged.insert(k.clone(), v.clone());
            }
        }
    }
    merged
}

pub fn cfg_string(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(|v| match v {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    })
}

pub fn cfg_path(map: &serde_json::Map<String, Value>, key: &str) -> Option<PathBuf> {
    cfg_string(map, key).map(PathBuf::from)
}

pub fn cfg_bool(map: &serde_json::Map<String, Value>, key: &str) -> Option<bool> {
    map.get(key).and_then(|v| match v {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Some(true),
            "false" | "0" | "no" => Some(false),
            _ => None,
        },
        _ => None,
    })
}

pub fn cfg_path_list(map: &serde_json::Map<String, Value>, key: &str) -> Vec<PathBuf> {
    match map.get(key) {
        Some(Value::String(s)) if !s.trim().is_empty() => vec![PathBuf::from(s.trim())],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .collect(),
        _ => Vec::new(),
    }
}

fn load_registry(home: &Path) -> SecretsRegistry {
    let path = secrets_path(home);
    match fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
        Err(_) => SecretsRegistry::default(),
    }
}

fn save_registry(reg: &SecretsRegistry, home: &Path) -> io::Result<PathBuf> {
    let path = secrets_path(home);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let payload = format!("{}\n", serde_json::to_string_pretty(reg).unwrap());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        f.write_all(payload.as_bytes())?;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        fs::write(&path, payload)?;
    }
    Ok(path)
}

fn default_cli_yml_value() -> Value {
    json!({
        "schema_version": "riffty-cli-config.v1",
        "defaults": {
            "provider": "openrouter",
            "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
            "api_key_env": "OPENROUTER_API_KEY",
            "offline": true
        },
        "commands": {
            "riffty.check": {
                "offline": true,
                "format": "json"
            },
            "riffty.verify": {
                "strict": true
            },
            "riffty.rules": {
                "strict_unique": true
            },
            "riffty.prove": {
                "offline": true,
                "strict": true
            },
            "riffty-rsi.discover": {
                "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
                "fallback_models": [],
                "api_key_env": "OPENROUTER_API_KEY",
                "max_candidates": 10
            },
            "riffty-spec.reachability": { "json": true },
            "riffty-spec.run": { "provider": "mock", "silent": true },
            "riffty-orchestrator.solve": {
                "provider": "openrouter",
                "model": "nvidia/nemotron-3-ultra-550b-a55b:free",
                "api_key_env": "OPENROUTER_API_KEY",
                "max_turns": 3
            }
        }
    })
}

fn sync_active_to_cli_json(home: &Path, provider: &str, model: &str, api_key_env: &str) -> io::Result<()> {
    let yml_path = cli_yml_path(home);
    let mut cfg: Value = find_cli_config_in_dir(home)
        .and_then(|p| load_cli_config_file(&p))
        .unwrap_or_else(default_cli_yml_value);

    if let Some(obj) = cfg.as_object_mut() {
        let defs = obj
            .entry("defaults")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(d) = defs {
            d.insert("provider".to_string(), json!(provider));
            d.insert("model".to_string(), json!(model));
            d.insert("api_key_env".to_string(), json!(api_key_env));
        }
        let cmds = obj
            .entry("commands")
            .or_insert_with(|| json!({}))
            .as_object_mut();
        if let Some(c) = cmds {
            if let Some(d) = c
                .entry("riffty-rsi.discover")
                .or_insert_with(|| json!({}))
                .as_object_mut()
            {
                d.insert("model".to_string(), json!(model));
                d.insert("api_key_env".to_string(), json!(api_key_env));
            }
            if let Some(s) = c
                .entry("riffty-orchestrator.solve")
                .or_insert_with(|| json!({}))
                .as_object_mut()
            {
                s.insert("provider".to_string(), json!(provider));
                s.insert("model".to_string(), json!(model));
                s.insert("api_key_env".to_string(), json!(api_key_env));
            }
        }
    }

    save_cli_config_yml(&yml_path, &cfg)
}

fn list_model_views(home: &Path, query: Option<&str>, ready_only: bool) -> Vec<ModelView> {
    let reg = load_registry(home);
    let active = reg.active_model.as_deref();
    let mut views: Vec<ModelView> = Vec::new();
    let mut seen: BTreeMap<String, bool> = BTreeMap::new();

    for c in CURATED_MODELS {
        let stored = reg.models.get(c.model);
        let env_val = std::env::var(c.api_key_env).unwrap_or_default();
        let (key_val, source) = match stored {
            Some(e) if !e.api_key.trim().is_empty() => (e.api_key.as_str(), "secrets.json"),
            _ if !env_val.trim().is_empty() => (env_val.as_str(), "env"),
            _ => ("", "missing"),
        };
        views.push(ModelView {
            model: c.model.to_string(),
            alias: c.alias.to_string(),
            provider: c.provider.to_string(),
            api_key_env: c.api_key_env.to_string(),
            ready: !key_val.trim().is_empty(),
            key_source: source.to_string(),
            masked_key: mask_secret(key_val),
            active: active == Some(c.model),
            description: c.description.to_string(),
        });
        seen.insert(c.model.to_string(), true);
    }

    for (m, e) in &reg.models {
        if seen.contains_key(m) {
            continue;
        }
        let has_key = !e.api_key.trim().is_empty();
        views.push(ModelView {
            model: e.model.clone(),
            alias: e.alias.clone(),
            provider: e.provider.clone(),
            api_key_env: e.api_key_env.clone(),
            ready: has_key,
            key_source: if has_key { "secrets.json" } else { "missing" }.to_string(),
            masked_key: mask_secret(&e.api_key),
            active: active == Some(m.as_str()),
            description: "Custom model".to_string(),
        });
    }

    views.retain(|v| !ready_only || v.ready);
    if let Some(q) = query {
        let ql = q.trim().to_ascii_lowercase();
        views.retain(|v| {
            v.model.to_ascii_lowercase().contains(&ql)
                || v.alias.to_ascii_lowercase().contains(&ql)
                || v.provider.to_ascii_lowercase().contains(&ql)
                || v.description.to_ascii_lowercase().contains(&ql)
        });
    }
    views
}

fn add_model_entry(
    home: &Path,
    provider: &str,
    model: &str,
    alias: Option<&str>,
    api_key_env: &str,
    api_key: &str,
    set_active: bool,
) -> Result<Value, String> {
    if model.trim().is_empty() || api_key.trim().is_empty() {
        return Err("Both model and API key must be non-empty.".to_string());
    }
    let mut reg = load_registry(home);
    let prov = provider.trim().to_ascii_lowercase();
    let mod_id = model.trim().to_string();
    let al = alias.unwrap_or(mod_id.as_str()).trim().to_string();
    let env_name = api_key_env.trim().to_string();

    reg.models.insert(
        mod_id.clone(),
        StoredModelEntry {
            provider: prov.clone(),
            model: mod_id.clone(),
            alias: al.clone(),
            api_key_env: env_name.clone(),
            api_key: api_key.trim().to_string(),
        },
    );
    let activated = set_active || reg.active_model.is_none();
    if activated {
        reg.active_model = Some(mod_id.clone());
        sync_active_to_cli_json(home, &prov, &mod_id, &env_name).map_err(|e| e.to_string())?;
    }
    let sf = save_registry(&reg, home).map_err(|e| e.to_string())?;
    Ok(json!({
        "model": mod_id,
        "provider": prov,
        "alias": al,
        "masked_key": mask_secret(api_key),
        "active": activated,
        "secrets_file": sf.display().to_string(),
    }))
}

fn use_model_entry(home: &Path, selector: &str) -> Result<Value, String> {
    let mut reg = load_registry(home);
    let found = reg
        .models
        .values()
        .find(|e| e.model == selector || e.alias == selector)
        .cloned()
        .ok_or_else(|| format!("Model '{selector}' is not configured yet. Run `riffty models add` first."))?;

    reg.active_model = Some(found.model.clone());
    save_registry(&reg, home).map_err(|e| e.to_string())?;
    sync_active_to_cli_json(home, &found.provider, &found.model, &found.api_key_env)
        .map_err(|e| e.to_string())?;

    Ok(json!({
        "active_model": found.model,
        "provider": found.provider,
        "alias": found.alias,
        "masked_key": mask_secret(&found.api_key),
    }))
}

fn read_secret_prompt(prompt: &str) -> io::Result<String> {
    eprint!("{prompt}");
    io::stderr().flush()?;
    let is_tty = io::stdin().is_terminal();
    #[cfg(unix)]
    if is_tty {
        let _ = Command::new("stty").arg("-echo").status();
    }
    let mut line = String::new();
    let res = io::stdin().read_line(&mut line);
    #[cfg(unix)]
    if is_tty {
        let _ = Command::new("stty").arg("echo").status();
        eprintln!();
    }
    res?;
    Ok(line.trim().to_string())
}

fn read_line_prompt(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

pub fn run_models(args: ModelsArgs) -> ExitCode {
    let home = default_home();
    match args.command {
        ModelsSubcommand::List { ready, json } => {
            let rows = list_model_views(&home, None, ready);
            print_model_views(&rows, json);
            ExitCode::SUCCESS
        }
        ModelsSubcommand::Search { query, ready, json } => {
            let rows = list_model_views(&home, Some(&query), ready);
            print_model_views(&rows, json);
            ExitCode::SUCCESS
        }
        ModelsSubcommand::Active { json } => {
            let rows = list_model_views(&home, None, false);
            if let Some(act) = rows.into_iter().find(|r| r.active) {
                if json {
                    println!("{}", serde_json::to_string_pretty(&act).unwrap());
                } else {
                    let state = if act.ready { "READY" } else { "NO_KEY" };
                    println!(
                        "Active model: {} ({}) | status={} | key={} ({})",
                        act.model, act.provider, state, act.masked_key, act.key_source
                    );
                }
            } else if json {
                println!("{}", json!({"active_model": null, "ready": false}));
            } else {
                println!("No active model set. Run `riffty models add` to configure one.");
            }
            ExitCode::SUCCESS
        }
        ModelsSubcommand::Use { selector } => match use_model_entry(&home, &selector) {
            Ok(v) => {
                println!("{}", serde_json::to_string_pretty(&v).unwrap());
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("ERROR: {e}");
                ExitCode::from(1)
            }
        },
        ModelsSubcommand::Add {
            provider,
            model,
            alias,
            key_stdin,
            no_activate,
        } => {
            let result = if let Some(m) = model {
                let prov = provider.unwrap_or_else(|| "openrouter".to_string());
                let env_name = format!("{}_API_KEY", prov.to_ascii_uppercase());
                let key = if key_stdin {
                    let mut buf = String::new();
                    if let Err(e) = io::stdin().read_to_string(&mut buf) {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                    buf.trim().to_string()
                } else {
                    match read_secret_prompt(&format!("Paste API key for {m} (hidden): ")) {
                        Ok(k) => k,
                        Err(e) => {
                            eprintln!("ERROR: {e}");
                            return ExitCode::from(1);
                        }
                    }
                };
                add_model_entry(&home, &prov, &m, alias.as_deref(), &env_name, &key, !no_activate)
            } else {
                println!("\nSelect a model to configure:");
                for (i, c) in CURATED_MODELS.iter().enumerate() {
                    println!("  {}) [{}] {}  ({})", i + 1, c.provider, c.model, c.alias);
                }
                let custom_idx = CURATED_MODELS.len() + 1;
                println!("  {}) Custom provider & model ID", custom_idx);

                let choice_str = read_line_prompt(&format!("\nChoice [1-{custom_idx}] (default 1): "))
                    .unwrap_or_else(|_| "1".to_string());
                let choice: usize = if choice_str.is_empty() {
                    1
                } else {
                    choice_str.parse().unwrap_or(0)
                };

                let (prov, mod_id, al, env_name) = if (1..=CURATED_MODELS.len()).contains(&choice) {
                    let c = &CURATED_MODELS[choice - 1];
                    (
                        c.provider.to_string(),
                        c.model.to_string(),
                        c.alias.to_string(),
                        c.api_key_env.to_string(),
                    )
                } else if choice == custom_idx {
                    let p = read_line_prompt("Provider (openrouter/gemini/openai/anthropic) [openrouter]: ")
                        .unwrap_or_default();
                    let p = if p.is_empty() { "openrouter".to_string() } else { p };
                    let m = read_line_prompt("Model ID (e.g. nvidia/llama-3.3-nemotron-super-49b-v1): ")
                        .unwrap_or_default();
                    let a = read_line_prompt(&format!("Short alias [{m}]: ")).unwrap_or_default();
                    let a = if a.is_empty() { m.clone() } else { a };
                    let env_def = format!("{}_API_KEY", p.to_ascii_uppercase());
                    let e = read_line_prompt(&format!("Env var name [{env_def}]: ")).unwrap_or_default();
                    let e = if e.is_empty() { env_def } else { e };
                    (p, m, a, e)
                } else {
                    eprintln!("ERROR: Invalid choice '{choice_str}'.");
                    return ExitCode::from(2);
                };

                let key = match read_secret_prompt(&format!("Paste API key for {mod_id} (hidden): ")) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("ERROR: {e}");
                        return ExitCode::from(1);
                    }
                };
                let act_ans = read_line_prompt("Set as active model? [Y/n]: ")
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                let set_active = act_ans.is_empty() || act_ans == "y" || act_ans == "yes";
                add_model_entry(&home, &prov, &mod_id, Some(&al), &env_name, &key, set_active)
            };

            match result {
                Ok(v) => {
                    println!("{}", serde_json::to_string_pretty(&v).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::from(1)
                }
            }
        }
    }
}

fn coerce_config_value(raw: &str) -> Value {
    let trimmed = raw.trim();
    match trimmed.to_ascii_lowercase().as_str() {
        "true" => Value::Bool(true),
        "false" => Value::Bool(false),
        "null" => Value::Null,
        _ => {
            if let Ok(i) = trimmed.parse::<i64>() {
                Value::Number(i.into())
            } else {
                Value::String(trimmed.to_string())
            }
        }
    }
}

pub fn set_cli_config_key(
    target_path: &Path,
    dotted_key: &str,
    raw_value: &str,
) -> io::Result<Value> {
    let mut cfg = load_cli_config_file(target_path).unwrap_or_else(default_cli_yml_value);
    let val = coerce_config_value(raw_value);

    let key = dotted_key.trim();
    let root = cfg
        .as_object_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "config root must be an object"))?;

    if let Some(rest) = key.strip_prefix("defaults.") {
        let defs = root
            .entry("defaults")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        defs.insert(rest.to_string(), val.clone());
    } else if let Some((cmd_part, field)) = key.rsplit_once('.') {
        let cmd_key = if cmd_part.contains('.') || cmd_part.starts_with("riffty") {
            cmd_part.to_string()
        } else {
            format!("riffty.{cmd_part}")
        };
        let cmds = root
            .entry("commands")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        let entry = cmds
            .entry(cmd_key.clone())
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        entry.insert(field.to_string(), val.clone());
    } else {
        let defs = root
            .entry("defaults")
            .or_insert_with(|| json!({}))
            .as_object_mut()
            .unwrap();
        defs.insert(key.to_string(), val.clone());
    }

    save_cli_config_yml(target_path, &cfg)?;
    Ok(json!({
        "config": target_path.display().to_string(),
        "key": key,
        "value": val,
    }))
}

pub fn run_config(args: ConfigArgs) -> ExitCode {
    let home = default_home();
    match args.command {
        ConfigSubcommand::Init { repo, force } => {
            let target = match repo {
                Some(r) => r.join(".riffty").join("cli.yml"),
                None => cli_yml_path(&home),
            };
            if target.exists() && !force {
                eprintln!(
                    "ERROR: Config already exists at {} (pass --force to overwrite)",
                    target.display()
                );
                return ExitCode::from(1);
            }
            if let Err(e) = save_cli_config_yml(&target, &default_cli_yml_value()) {
                eprintln!("ERROR: {e}");
                return ExitCode::from(1);
            }
            println!("{}", json!({"written": target.display().to_string()}));
            ExitCode::SUCCESS
        }
        ConfigSubcommand::Set { key, value, repo } => {
            let target = match repo {
                Some(r) => r.join(".riffty").join("cli.yml"),
                None => cli_yml_path(&home),
            };
            match set_cli_config_key(&target, &key, &value) {
                Ok(res) => {
                    println!("{}", serde_json::to_string_pretty(&res).unwrap());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("ERROR: {e}");
                    ExitCode::from(1)
                }
            }
        }
        ConfigSubcommand::Show { repo, json: as_json } => {
            let mut sources: Vec<String> = Vec::new();
            let mut merged = default_cli_yml_value();
            let repo_dir = repo.or_else(|| std::env::current_dir().ok());
            for dir_opt in [Some(home), repo_dir] {
                if let Some(dir) = dir_opt
                    && let Some(path) = find_cli_config_in_dir(&dir)
                    && let Some(layer) = load_cli_config_file(&path)
                {
                    sources.push(path.display().to_string());
                    if let (Some(dst), Some(src)) = (merged.as_object_mut(), layer.as_object()) {
                        if let Some(sv) = src.get("schema_version") {
                            dst.insert("schema_version".to_string(), sv.clone());
                        }
                        if let (Some(dd), Some(sd)) = (
                            dst.entry("defaults").or_insert_with(|| json!({})).as_object_mut(),
                            src.get("defaults").and_then(|v| v.as_object()),
                        ) {
                            for (k, v) in sd {
                                dd.insert(k.clone(), v.clone());
                            }
                        }
                        if let (Some(dc), Some(sc)) = (
                            dst.entry("commands").or_insert_with(|| json!({})).as_object_mut(),
                            src.get("commands").and_then(|v| v.as_object()),
                        ) {
                            for (cmd, vals) in sc {
                                if let Some(sv) = vals.as_object() {
                                    let entry = dc
                                        .entry(cmd.clone())
                                        .or_insert_with(|| json!({}))
                                        .as_object_mut()
                                        .unwrap();
                                    for (k, v) in sv {
                                        entry.insert(k.clone(), v.clone());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if as_json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "sources": sources,
                        "config": merged,
                    }))
                    .unwrap()
                );
            } else {
                if sources.is_empty() {
                    println!("# Built-in defaults (no ~/.riffty/cli.yml found yet; run `riffty config init`)");
                } else {
                    for s in &sources {
                        println!("# Loaded: {s}");
                    }
                }
                print!("{}", serde_yaml_ng::to_string(&merged).unwrap());
            }
            ExitCode::SUCCESS
        }
    }
}

fn print_model_views(rows: &[ModelView], as_json: bool) {
    if as_json {
        println!("{}", serde_json::to_string_pretty(rows).unwrap());
        return;
    }
    if rows.is_empty() {
        println!("No matching models found.");
        return;
    }
    for r in rows {
        let mark = if r.active { "* " } else { "  " };
        let state = if r.ready { "READY" } else { "NO_KEY" };
        println!(
            "{mark}[{state:6}] {:10} | {:42} | alias={} | key={} ({})",
            r.provider, r.model, r.alias, r.masked_key, r.key_source
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_search_use_and_0600_permissions() {
        let tmp = std::env::temp_dir().join(format!("riffty_models_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let res = add_model_entry(
            &tmp,
            "openrouter",
            "nvidia/llama-3.3-nemotron-super-49b-v1",
            Some("nemotron-super"),
            "OPENROUTER_API_KEY",
            "sk-or-v1-secret1234567890",
            true,
        )
        .unwrap();
        assert_eq!(res["active"], true);
        assert_eq!(res["masked_key"], "sk-or-...7890");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(secrets_path(&tmp)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let ready = list_model_views(&tmp, Some("nvidia"), true);
        assert_eq!(ready.len(), 1);
        assert!(ready[0].active);

        add_model_entry(
            &tmp,
            "openrouter",
            "google/gemini-2.5-flash",
            Some("openrouter-gemini-flash"),
            "OPENROUTER_API_KEY",
            "sk-or-v1-second99999999",
            false,
        )
        .unwrap();

        let switched = use_model_entry(&tmp, "openrouter-gemini-flash").unwrap();
        assert_eq!(switched["active_model"], "google/gemini-2.5-flash");
        assert!(cli_yml_path(&tmp).is_file());

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn cli_yml_set_and_global_repo_precedence() {
        let tmp = std::env::temp_dir().join(format!("riffty_cli_yml_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let home = tmp.join("home");
        let repo = tmp.join("repo");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&repo).unwrap();

        let global_yml = cli_yml_path(&home);
        set_cli_config_key(&global_yml, "defaults.offline", "true").unwrap();
        set_cli_config_key(&global_yml, "check.rules", "/global/rules").unwrap();
        set_cli_config_key(&global_yml, "prove.strict", "true").unwrap();

        let repo_yml = repo.join(".riffty").join("cli.yml");
        set_cli_config_key(&repo_yml, "check.rules", "./repo-rules").unwrap();

        let merged_check = load_cli_command_defaults_with_home("riffty.check", Some(&repo), &home);
        assert_eq!(cfg_bool(&merged_check, "offline"), Some(true));
        assert_eq!(
            cfg_path(&merged_check, "rules"),
            Some(PathBuf::from("./repo-rules"))
        );

        let merged_prove = load_cli_command_defaults_with_home("riffty.prove", Some(&repo), &home);
        assert_eq!(cfg_bool(&merged_prove, "strict"), Some(true));

        let _ = fs::remove_dir_all(&tmp);
    }
}
