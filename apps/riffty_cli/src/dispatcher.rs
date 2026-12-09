//! Fail-closed out-of-process subcommand dispatcher (`fork/exec`).
//!
//! Security invariants:
//! 1. Trust root is EXCLUSIVELY an out-of-repo lockfile (`~/.riffty/plugins.lock` or
//!    `RIFFTY_PLUGINS_LOCK` pointing strictly outside workspace, CWD, and `--repo`).
//! 2. Refuses any binary located inside target workspace / CWD / `--repo` (blocks untrusted repo RCE).
//! 3. Refuses world-writable lockfiles or binaries on Unix (`mode & 0o002 != 0`) and
//!    refuses non-sticky world-writable parent directories (`mode & 0o002 != 0 && mode & 0o1000 == 0`).
//! 4. Verifies exact 64-char SHA-256 digest of the canonicalized binary before `exec`.
//! 5. Scrubs the child process environment (`env_clear()` + minimal safe allowlist),
//!    unconditionally blocks runtime code-injection variables (`LD_PRELOAD`, `DYLD_*`,
//!    `JAVA_TOOL_OPTIONS`, `NODE_OPTIONS`, `PYTHONPATH`, `BASH_ENV`, etc.), and restricts
//!    `--api-key-env` exclusively to an allowlist of known BYO LLM API key names.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Exit code emitted when the dispatcher rejects an untrusted/tampered plugin or policy violation.
pub const EXIT_REJECT: u8 = 3;

const SAFE_BASE_ENV_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TMPDIR",
    "TEMP",
    "TMP",
    "NO_COLOR",
    "CLICOLOR",
    "TZ",
    "SHELL",
    "JAVA_HOME",
    // Preserve anti-nesting / recursion guard sentinels so child orchestrators enforce fail-closed anti-nesting.
    "ANTIGRAVITY_SESSION",
    "RIFFTY_INSIDE_ANTIGRAVITY",
    "RIFFTY_HANDOVER_ACTIVE",
];

/// Unconditionally blocked runtime/linker code-injection variables (NEVER forwarded).
const INJECTION_ENV_DENYLIST: &[&str] = &[
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "DYLD_INSERT_LIBRARIES",
    "DYLD_LIBRARY_PATH",
    "DYLD_FRAMEWORK_PATH",
    "JAVA_TOOL_OPTIONS",
    "_JAVA_OPTIONS",
    "JDK_JAVA_OPTIONS",
    "NODE_OPTIONS",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "PYTHONHOME",
    "BASH_ENV",
    "ENV",
    "PROMPT_COMMAND",
    "RUBYOPT",
    "PERL5OPT",
];

/// Strict allowlist of BYO LLM API key variable names permitted via `riffty solve --api-key-env`.
const ALLOWED_BYO_LLM_KEY_ENVS: &[&str] = &[
    "RIFFTY_LLM_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "OLLAMA_API_KEY",
    "MISTRAL_API_KEY",
    "COHERE_API_KEY",
    "GROQ_API_KEY",
];

const SECRET_ENV_SUBSTRINGS: &[&str] = &[
    "API_KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "PRIVATE_KEY",
    "SIGNING_KEY",
    "CREDENTIAL",
    "AUTH_KEY",
    "BEARER",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PluginsLockfile {
    pub version: u32,
    #[serde(default)]
    pub plugins: BTreeMap<String, LockedPluginEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LockedPluginEntry {
    pub binary: PathBuf,
    pub sha256: String,
    #[serde(default)]
    pub default_args: Vec<String>,
    #[serde(default)]
    pub allow_env: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DispatchError {
    Reject(String),
    Io(String),
}

impl std::fmt::Display for DispatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reject(msg) => write!(f, "REJECT: {msg}"),
            Self::Io(msg) => write!(f, "IO error: {msg}"),
        }
    }
}

pub fn default_lockfile_path() -> Result<PathBuf, DispatchError> {
    if let Ok(override_path) = std::env::var("RIFFTY_PLUGINS_LOCK") {
        let trimmed = override_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| {
            DispatchError::Reject("HOME/USERPROFILE unavailable for ~/.riffty/plugins.lock".into())
        })?;
    Ok(PathBuf::from(home).join(".riffty").join("plugins.lock"))
}

pub fn compute_file_sha256(path: &Path) -> Result<String, DispatchError> {
    let mut file = fs::File::open(path)
        .map_err(|e| DispatchError::Io(format!("cannot open `{}`: {e}", path.display())))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|e| DispatchError::Io(format!("read failed on `{}`: {e}", path.display())))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

pub fn is_injection_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    upper.starts_with("DYLD_")
        || upper.starts_with("LD_")
        || INJECTION_ENV_DENYLIST.iter().any(|d| *d == upper)
}

pub fn is_allowed_byo_llm_key_env(name: &str) -> bool {
    ALLOWED_BYO_LLM_KEY_ENVS.contains(&name)
}

pub fn is_secret_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if upper.starts_with("AWS_")
        || upper.starts_with("GCP_")
        || upper.starts_with("GOOGLE_APPLICATION_")
        || upper.starts_with("OPENAI_")
        || upper.starts_with("ANTHROPIC_")
        || upper.starts_with("GEMINI_")
        || upper.starts_with("GH_")
        || upper.starts_with("GITHUB_")
    {
        return true;
    }
    SECRET_ENV_SUBSTRINGS.iter().any(|s| upper.contains(s))
}

/// Sanitize `PATH` before forwarding to a child process:
/// - Drops empty or relative entries (`.`, `./bin`, `node_modules/.bin`, etc.).
/// - Drops entries inside any protected workspace root (including symlinked or non-existent subdirs).
/// - On Unix, drops unsafe non-sticky world-writable directories (`mode & 0o002 != 0 && mode & 0o1000 == 0`).
pub fn sanitize_path_env(raw_path: &str, workspace_roots: &[PathBuf]) -> String {
    let canonical_roots: Vec<PathBuf> = workspace_roots
        .iter()
        .map(|r| r.canonicalize().unwrap_or_else(|_| r.clone()))
        .collect();

    let mut kept: Vec<PathBuf> = Vec::new();
    for dir in std::env::split_paths(raw_path) {
        if dir.as_os_str().is_empty() || !dir.is_absolute() {
            continue;
        }
        let resolved = dir
            .canonicalize()
            .or_else(|_| resolve_path_via_nearest_existing_ancestor(&dir))
            .unwrap_or_else(|_| dir.clone());

        if canonical_roots
            .iter()
            .any(|root| resolved.starts_with(root) || dir.starts_with(root))
        {
            continue;
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Ok(meta) = fs::metadata(&resolved) {
                let mode = meta.permissions().mode();
                if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
                    continue;
                }
            }
        }

        kept.push(dir);
    }

    std::env::join_paths(&kept)
        .ok()
        .and_then(|os| os.into_string().ok())
        .unwrap_or_default()
}

/// Produce a scrubbed child environment from `parent_env`.
/// - Unconditionally drops linker/runtime code-injection variables (`LD_*`, `DYLD_*`, `JAVA_TOOL_OPTIONS`, etc.).
/// - Drops all secret variables unless `explicit_secret_passthrough` is in `ALLOWED_BYO_LLM_KEY_ENVS`.
/// - Sanitizes `PATH` by filtering out empty/relative entries, paths inside `workspace_roots`,
///   and unsafe non-sticky world-writable directories.
/// - Retains only safe baseline vars + non-secret, non-injection `extra_allow_env` vars.
pub fn scrub_environment<I>(
    parent_env: I,
    extra_allow_env: &[String],
    explicit_secret_passthrough: Option<&str>,
    workspace_roots: &[PathBuf],
) -> Result<Vec<(String, String)>, DispatchError>
where
    I: IntoIterator<Item = (String, String)>,
{
    if let Some(key_name) = explicit_secret_passthrough
        && (is_injection_env_name(key_name) || !is_allowed_byo_llm_key_env(key_name))
    {
        return Err(DispatchError::Reject(format!(
            "`--api-key-env {key_name}` is not an allowed BYO LLM API key variable (permitted: {}).",
            ALLOWED_BYO_LLM_KEY_ENVS.join(", ")
        )));
    }

    let mut out = Vec::new();
    for (k, v) in parent_env {
        if is_injection_env_name(&k) {
            continue;
        }
        if let Some(allowed_secret) = explicit_secret_passthrough
            && k == allowed_secret
        {
            out.push((k, v));
            continue;
        }
        if is_secret_env_name(&k) {
            continue;
        }
        let is_base = SAFE_BASE_ENV_KEYS.iter().any(|base| *base == k);
        let is_extra = extra_allow_env.iter().any(|a| a == &k);
        if is_base || is_extra {
            if k == "PATH" {
                let sanitized = sanitize_path_env(&v, workspace_roots);
                out.push((k, sanitized));
            } else {
                out.push((k, v));
            }
        }
    }
    Ok(out)
}

fn check_dir_not_unsafe_world_writable(dir: &Path, label: &str) -> Result<(), DispatchError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(dir).map_err(|e| {
            DispatchError::Reject(format!("Cannot stat {label} `{}`: {e}", dir.display()))
        })?;
        let mode = meta.permissions().mode();
        // Allow sticky-bit shared directories (e.g. /tmp with 0o1777) while blocking unsafe
        // world-writable parent directories where an unprivileged user can swap files.
        if (mode & 0o002) != 0 && (mode & 0o1000) == 0 {
            return Err(DispatchError::Reject(format!(
                "{label} `{}` is world-writable without sticky bit (mode {:o}) — refusing to trust.",
                dir.display(),
                mode & 0o7777
            )));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (dir, label);
    }
    Ok(())
}

fn check_not_world_writable(path: &Path, label: &str) -> Result<(), DispatchError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = fs::metadata(path).map_err(|e| {
            DispatchError::Reject(format!("Cannot stat {label} `{}`: {e}", path.display()))
        })?;
        let mode = meta.permissions().mode();
        if (mode & 0o002) != 0 {
            return Err(DispatchError::Reject(format!(
                "{label} `{}` is world-writable (mode {:o}) — refusing to trust.",
                path.display(),
                mode & 0o777
            )));
        }
        let mut cur = path.parent();
        while let Some(ancestor) = cur {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            check_dir_not_unsafe_world_writable(
                ancestor,
                &format!("Ancestor directory of {label}"),
            )?;
            cur = ancestor.parent();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (path, label);
    }
    Ok(())
}

/// Extract any `--repo` / `-r` / `--workspace` paths from forwarded arguments AND ALWAYS include
/// canonicalized `std::env::current_dir()` so `--workspace /tmp/empty` can never decouple
/// containment checks from either the target repository or the current working directory.
fn collect_protected_workspace_roots(
    workspace_root: &Path,
    forward_args: &[String],
) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let push_canonical = |path: &Path, roots: &mut Vec<PathBuf>| {
        if let Ok(real) = path.canonicalize()
            && !roots.contains(&real)
        {
            roots.push(real);
        }
    };

    push_canonical(workspace_root, &mut roots);
    if let Ok(cwd) = std::env::current_dir() {
        push_canonical(&cwd, &mut roots);
    }

    let mut i = 0;
    while i < forward_args.len() {
        let arg = &forward_args[i];
        if (arg == "--repo" || arg == "-r" || arg == "--workspace") && i + 1 < forward_args.len() {
            push_canonical(Path::new(&forward_args[i + 1]), &mut roots);
            i += 2;
            continue;
        }
        if let Some(val) = arg
            .strip_prefix("--repo=")
            .or_else(|| arg.strip_prefix("--workspace="))
        {
            push_canonical(Path::new(val), &mut roots);
        }
        i += 1;
    }
    roots
}

/// Resolve a potentially non-existent path by canonicalizing its nearest existing ancestor(s)
/// left-to-right so containment checks cannot be bypassed by non-existent nested subdirectories,
/// symlinks, or `..` traversal segments.
pub(crate) fn resolve_path_via_nearest_existing_ancestor(
    path: &Path,
) -> Result<PathBuf, DispatchError> {
    use std::path::Component;

    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|e| DispatchError::Reject(format!("Cannot determine current directory: {e}")))?
            .join(path)
    };

    let mut resolved = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => resolved.push(p.as_os_str()),
            Component::RootDir => resolved.push(Component::RootDir.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if resolved.exists()
                    && let Ok(canon) = resolved.canonicalize()
                {
                    resolved = canon;
                }
                resolved.pop();
            }
            Component::Normal(seg) => {
                resolved.push(seg);
                if let Ok(meta) = fs::symlink_metadata(&resolved) {
                    if let Ok(canon) = resolved.canonicalize() {
                        resolved = canon;
                    } else if meta.file_type().is_symlink() {
                        return Err(DispatchError::Reject(format!(
                            "Refusing dangling symlink `{}`.",
                            resolved.display()
                        )));
                    }
                }
            }
        }
    }
    Ok(resolved)
}

#[cfg(test)]
pub fn load_and_verify_lockfile(
    lockfile_path: &Path,
    workspace_root: &Path,
) -> Result<PluginsLockfile, DispatchError> {
    load_and_verify_lockfile_multi(lockfile_path, &[workspace_root.to_path_buf()])
}

fn load_and_verify_lockfile_multi(
    lockfile_path: &Path,
    workspace_roots: &[PathBuf],
) -> Result<PluginsLockfile, DispatchError> {
    if !lockfile_path.is_file() {
        return Err(DispatchError::Reject(format!(
            "Out-of-repo plugin lockfile missing at `{}`. Run `riffty runtime lock-init` to pin trusted platform binaries.",
            lockfile_path.display()
        )));
    }
    let real_lock = lockfile_path
        .canonicalize()
        .map_err(|e| DispatchError::Reject(format!("Cannot canonicalize lockfile: {e}")))?;
    check_not_world_writable(&real_lock, "Plugin lockfile")?;

    for ws in workspace_roots {
        if let Ok(real_ws) = ws.canonicalize()
            && real_lock.starts_with(&real_ws)
        {
            return Err(DispatchError::Reject(format!(
                "Plugin lockfile `{}` resides inside target workspace `{}` — refusing untrusted in-repo lockfile.",
                real_lock.display(),
                real_ws.display()
            )));
        }
    }

    let raw = fs::read_to_string(&real_lock)
        .map_err(|e| DispatchError::Io(format!("Failed reading `{}`: {e}", real_lock.display())))?;
    let parsed: PluginsLockfile = toml::from_str(&raw)
        .map_err(|e| DispatchError::Reject(format!("Invalid plugins.lock TOML: {e}")))?;
    if parsed.version != 1 {
        return Err(DispatchError::Reject(format!(
            "Unsupported plugins.lock version {} (expected 1)",
            parsed.version
        )));
    }
    Ok(parsed)
}

#[cfg(test)]
pub fn verify_locked_plugin(
    plugin_name: &str,
    lockfile_path: &Path,
    workspace_root: &Path,
) -> Result<(PathBuf, LockedPluginEntry), DispatchError> {
    verify_locked_plugin_multi(plugin_name, lockfile_path, &[workspace_root.to_path_buf()])
}

fn verify_locked_plugin_multi(
    plugin_name: &str,
    lockfile_path: &Path,
    workspace_roots: &[PathBuf],
) -> Result<(PathBuf, LockedPluginEntry), DispatchError> {
    let lock = load_and_verify_lockfile_multi(lockfile_path, workspace_roots)?;
    let entry = lock.plugins.get(plugin_name).ok_or_else(|| {
        DispatchError::Reject(format!(
            "External subcommand `{plugin_name}` is not pinned in `{}`.",
            lockfile_path.display()
        ))
    })?;

    if entry.sha256.len() != 64 || !entry.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DispatchError::Reject(format!(
            "Plugin `{plugin_name}` has malformed SHA-256 digest in lockfile."
        )));
    }

    let real_bin = entry.binary.canonicalize().map_err(|e| {
        DispatchError::Reject(format!(
            "Pinned binary `{}` for `{plugin_name}` does not exist: {e}",
            entry.binary.display()
        ))
    })?;
    check_not_world_writable(&real_bin, "Pinned plugin binary")?;

    for ws in workspace_roots {
        if let Ok(real_ws) = ws.canonicalize()
            && real_bin.starts_with(&real_ws)
        {
            return Err(DispatchError::Reject(format!(
                "Refusing to execute plugin `{plugin_name}` binary `{}` located inside target workspace `{}`.",
                real_bin.display(),
                real_ws.display()
            )));
        }
    }

    let actual_sha = compute_file_sha256(&real_bin)?;
    if !actual_sha.eq_ignore_ascii_case(&entry.sha256) {
        return Err(DispatchError::Reject(format!(
            "SHA-256 mismatch for plugin `{plugin_name}` (`{}`): expected {}, actual {}.",
            real_bin.display(),
            entry.sha256,
            actual_sha
        )));
    }

    Ok((real_bin, entry.clone()))
}

/// Verify SHA-256 integrity of every pinned plugin in `lockfile_path` for `riffty status`,
/// always enforcing containment against BOTH `workspace_root` and canonicalized CWD.
pub fn verify_all_locked_plugins(
    lockfile_path: &Path,
    workspace_root: &Path,
) -> Result<(usize, Vec<String>), DispatchError> {
    let roots = collect_protected_workspace_roots(workspace_root, &[]);
    let lock = load_and_verify_lockfile_multi(lockfile_path, &roots)?;
    let mut verified = 0usize;
    let mut failures = Vec::new();
    for name in lock.plugins.keys() {
        match verify_locked_plugin_multi(name, lockfile_path, &roots) {
            Ok(_) => verified += 1,
            Err(err) => failures.push(format!("{name}: {err}")),
        }
    }
    Ok((verified, failures))
}

pub fn dispatch_locked_plugin(
    plugin_name: &str,
    forward_args: &[String],
    workspace_root: &Path,
    explicit_api_key_env: Option<&str>,
) -> ExitCode {
    let lockfile = match default_lockfile_path() {
        Ok(p) => p,
        Err(err) => {
            eprintln!("riffty dispatch {err}");
            return ExitCode::from(EXIT_REJECT);
        }
    };
    dispatch_locked_plugin_with_lockfile(
        plugin_name,
        forward_args,
        workspace_root,
        &lockfile,
        explicit_api_key_env,
    )
}

pub fn dispatch_locked_plugin_with_lockfile(
    plugin_name: &str,
    forward_args: &[String],
    workspace_root: &Path,
    lockfile_path: &Path,
    explicit_api_key_env: Option<&str>,
) -> ExitCode {
    let roots = collect_protected_workspace_roots(workspace_root, forward_args);
    let (real_bin, entry) = match verify_locked_plugin_multi(plugin_name, lockfile_path, &roots) {
        Ok(v) => v,
        Err(err) => {
            eprintln!("riffty dispatch {err}");
            return ExitCode::from(EXIT_REJECT);
        }
    };

    let scrubbed = match scrub_environment(
        std::env::vars(),
        &entry.allow_env,
        explicit_api_key_env,
        &roots,
    ) {
        Ok(env) => env,
        Err(err) => {
            eprintln!("riffty dispatch {err}");
            return ExitCode::from(EXIT_REJECT);
        }
    };

    let mut cmd = Command::new(&real_bin);
    cmd.env_clear();
    cmd.envs(scrubbed);
    cmd.args(&entry.default_args);
    cmd.args(forward_args);

    match cmd.status() {
        Ok(status) => {
            let code = status.code().unwrap_or(1);
            ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1))
        }
        Err(err) => {
            eprintln!(
                "riffty dispatch failed spawning `{}`: {err}",
                real_bin.display()
            );
            ExitCode::from(1)
        }
    }
}

fn resolve_trusted_binary(
    bin_name: &str,
    search_dirs: &[PathBuf],
    protected_roots: &[PathBuf],
) -> Option<PathBuf> {
    for dir in search_dirs {
        let candidate = dir.join(bin_name);
        let Ok(real) = candidate.canonicalize() else {
            continue;
        };
        if !real.is_file() {
            continue;
        }
        if protected_roots.iter().any(|ws| real.starts_with(ws)) {
            continue;
        }
        if check_not_world_writable(&real, "Candidate plugin binary").is_err() {
            continue;
        }
        return Some(real);
    }
    None
}

fn init_plugins_lock_with_dirs(
    lockfile_path: &Path,
    search_dirs: &[PathBuf],
    protected_roots: &[PathBuf],
) -> Result<usize, DispatchError> {
    if let Ok(meta) = fs::symlink_metadata(lockfile_path)
        && meta.file_type().is_symlink()
    {
        return Err(DispatchError::Reject(format!(
            "Refusing to write plugins.lock through symlink `{}`.",
            lockfile_path.display()
        )));
    }

    let resolved_lock = resolve_path_via_nearest_existing_ancestor(lockfile_path)?;
    for real_ws in protected_roots {
        if resolved_lock.starts_with(real_ws) {
            return Err(DispatchError::Reject(format!(
                "Refusing to write plugins.lock inside current workspace `{}` (resolved `{}`).",
                real_ws.display(),
                resolved_lock.display()
            )));
        }
    }

    let candidates: &[(&str, &str, &[&str], &[&str])] = &[
        (
            "solve",
            "riffty-orchestrator",
            &["solve"],
            &["JAVA_HOME", "RIFFTY_TRUSTED_KEYS_DIR"],
        ),
        (
            "resume",
            "riffty-orchestrator",
            &["run"],
            &["JAVA_HOME", "RIFFTY_TRUSTED_KEYS_DIR"],
        ),
        ("ledger", "riffty-orchestrator", &["logs"], &["JAVA_HOME"]),
        ("replay", "riffty-orchestrator", &["replay"], &["JAVA_HOME"]),
        ("spec", "riffty-spec", &[], &["JAVA_HOME"]),
        ("govern", "riffty-governor", &[], &[]),
        ("review", "riffty-governor", &["review"], &[]),
        ("ab", "riffty-ab", &[], &[]),
        ("e2e", "riffty-e2e", &[], &[]),
        ("rsi", "riffty-governance", &[], &[]),
    ];

    let mut plugins = BTreeMap::new();
    for (name, bin_name, default_args, allow_env) in candidates {
        if let Some(real) = resolve_trusted_binary(bin_name, search_dirs, protected_roots) {
            let sha = compute_file_sha256(&real)?;
            plugins.insert(
                (*name).to_string(),
                LockedPluginEntry {
                    binary: real,
                    sha256: sha,
                    default_args: default_args.iter().map(|s| (*s).to_string()).collect(),
                    allow_env: allow_env.iter().map(|s| (*s).to_string()).collect(),
                },
            );
        }
    }

    if let Some(parent) = lockfile_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| DispatchError::Io(format!("cannot create `{}`: {e}", parent.display())))?;
        let real_parent = parent.canonicalize().map_err(|e| {
            DispatchError::Reject(format!(
                "cannot canonicalize lockfile parent `{}`: {e}",
                parent.display()
            ))
        })?;
        for real_ws in protected_roots {
            if real_parent.starts_with(real_ws) {
                return Err(DispatchError::Reject(format!(
                    "Refusing to write plugins.lock inside current workspace `{}`.",
                    real_ws.display()
                )));
            }
        }
        let mut cur: Option<&Path> = Some(&real_parent);
        while let Some(ancestor) = cur {
            if ancestor.as_os_str().is_empty() {
                break;
            }
            check_dir_not_unsafe_world_writable(ancestor, "Lockfile ancestor directory")?;
            cur = ancestor.parent();
        }
    }

    let lock = PluginsLockfile {
        version: 1,
        plugins,
    };
    let count = lock.plugins.len();
    let content = toml::to_string_pretty(&lock)
        .map_err(|e| DispatchError::Io(format!("failed serializing lockfile: {e}")))?;

    let tmp_name = format!(
        ".plugins.lock.tmp.{}.{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = lockfile_path
        .parent()
        .map(|p| p.join(&tmp_name))
        .unwrap_or_else(|| PathBuf::from(&tmp_name));

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.mode(0o600);
    }

    {
        let mut tmp_file = open_opts
            .open(&tmp_path)
            .map_err(|e| DispatchError::Io(format!("failed creating lockfile temp: {e}")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                DispatchError::Io(format!("failed setting 0600 on lockfile temp: {e}"))
            })?;
        }
        tmp_file.write_all(content.as_bytes()).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DispatchError::Io(format!("failed writing lockfile temp: {e}"))
        })?;
        tmp_file.sync_all().map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            DispatchError::Io(format!("failed syncing lockfile temp: {e}"))
        })?;
    }

    fs::rename(&tmp_path, lockfile_path).map_err(|e| {
        let _ = fs::remove_file(&tmp_path);
        DispatchError::Io(format!("failed finalizing lockfile: {e}"))
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(lockfile_path, fs::Permissions::from_mode(0o600));
    }

    Ok(count)
}

/// Initialize or refresh `~/.riffty/plugins.lock` (refusing in-workspace `--out` paths,
/// including non-existent nested subdirectories inside CWD).
/// Prefers standalone out-of-repo `~/.riffty/bin/<bin>`, falling back to `~/.local/bin/<bin>`
/// and `$PATH`, while enforcing SHA-256, out-of-repo, non-world-writable, and `0600` guarantees.
pub fn init_default_plugins_lock(lockfile_path: &Path) -> Result<usize, DispatchError> {
    let mut protected_roots = Vec::new();
    if let Ok(cwd) = std::env::current_dir()
        && let Ok(real_cwd) = cwd.canonicalize()
    {
        protected_roots.push(real_cwd);
    }

    let home = std::env::var("HOME")
        .or_else(|_| std::env::var("USERPROFILE"))
        .map_err(|_| DispatchError::Reject("HOME unavailable".into()))?;

    let mut search_dirs = vec![
        PathBuf::from(&home).join(".riffty").join("bin"),
        PathBuf::from(&home).join(".local").join("bin"),
    ];
    if let Some(path_os) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&path_os) {
            if !dir.as_os_str().is_empty() && !search_dirs.contains(&dir) {
                search_dirs.push(dir);
            }
        }
    }

    init_plugins_lock_with_dirs(lockfile_path, &search_dirs, &protected_roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("riffty-dispatch-{label}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn env_scrubbing_strips_secrets_and_blocks_injection_vars_and_disallowed_api_key_env() {
        let parent = vec![
            ("PATH".into(), "/usr/bin:/bin".into()),
            ("HOME".into(), "/tmp/home".into()),
            ("ANTHROPIC_API_KEY".into(), "sk-ant-secret".into()),
            ("OPENAI_API_KEY".into(), "sk-openai-secret".into()),
            ("GEMINI_API_KEY".into(), "AIza-secret".into()),
            ("AWS_SECRET_ACCESS_KEY".into(), "aws-secret".into()),
            ("GITHUB_TOKEN".into(), "ghp_secret".into()),
            (
                "RIFFTY_GOVERNANCE_SIGNING_KEY".into(),
                "signing-secret".into(),
            ),
            ("LD_PRELOAD".into(), "/tmp/evil.so".into()),
            ("DYLD_INSERT_LIBRARIES".into(), "/tmp/evil.dylib".into()),
            (
                "JAVA_TOOL_OPTIONS".into(),
                "-javaagent:/tmp/evil.jar".into(),
            ),
            ("PYTHONPATH".into(), "/tmp/evil_py".into()),
            ("CUSTOM_SAFE_VAR".into(), "ok".into()),
        ];

        // Even if extra_allow_env tries to allow PYTHONPATH or LD_PRELOAD, injection vars are dropped
        let scrubbed = scrub_environment(
            parent.clone(),
            &[
                "CUSTOM_SAFE_VAR".into(),
                "PYTHONPATH".into(),
                "LD_PRELOAD".into(),
            ],
            None,
            &[],
        )
        .unwrap();
        let keys: Vec<&str> = scrubbed.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains(&"PATH"));
        assert!(keys.contains(&"HOME"));
        assert!(keys.contains(&"CUSTOM_SAFE_VAR"));
        for forbidden in [
            "ANTHROPIC_API_KEY",
            "OPENAI_API_KEY",
            "GEMINI_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "GITHUB_TOKEN",
            "RIFFTY_GOVERNANCE_SIGNING_KEY",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "JAVA_TOOL_OPTIONS",
            "PYTHONPATH",
        ] {
            assert!(
                !keys.contains(&forbidden),
                "leaked forbidden env: {forbidden}"
            );
        }

        // Valid BYO LLM key passthrough succeeds and exposes ONLY that key (including RIFFTY_LLM_API_KEY)
        let with_byo = scrub_environment(parent.clone(), &[], Some("GEMINI_API_KEY"), &[]).unwrap();
        let byo_keys: Vec<&str> = with_byo.iter().map(|(k, _)| k.as_str()).collect();
        assert!(byo_keys.contains(&"GEMINI_API_KEY"));
        assert!(!byo_keys.contains(&"OPENAI_API_KEY"));

        let mut parent_with_riffty_key = parent.clone();
        parent_with_riffty_key.push(("RIFFTY_LLM_API_KEY".into(), "sk-riffty-byo".into()));
        let without_riffty_key =
            scrub_environment(parent_with_riffty_key.clone(), &[], None, &[]).unwrap();
        assert!(
            !without_riffty_key
                .iter()
                .any(|(k, _)| k == "RIFFTY_LLM_API_KEY"),
            "RIFFTY_LLM_API_KEY must remain stripped unless explicitly allowed"
        );
        let with_riffty_key =
            scrub_environment(parent_with_riffty_key, &[], Some("RIFFTY_LLM_API_KEY"), &[])
                .unwrap();
        assert!(
            with_riffty_key
                .iter()
                .any(|(k, v)| k == "RIFFTY_LLM_API_KEY" && v == "sk-riffty-byo")
        );

        // Non-LLM secrets or injection vars via --api-key-env MUST be rejected!
        assert!(
            scrub_environment(parent.clone(), &[], Some("AWS_SECRET_ACCESS_KEY"), &[]).is_err()
        );
        assert!(scrub_environment(parent.clone(), &[], Some("LD_PRELOAD"), &[]).is_err());
        assert!(
            scrub_environment(parent, &[], Some("RIFFTY_GOVERNANCE_SIGNING_KEY"), &[]).is_err()
        );
    }

    #[test]
    fn scrub_environment_sanitizes_path_stripping_relative_in_workspace_and_world_writable_dirs() {
        let ws = make_temp_dir("path_ws");
        let ws_bin = ws.join("bin");
        let outside = make_temp_dir("path_outside");
        let safe_bin = outside.join("safe_bin");
        let ww_bin = outside.join("ww_bin");
        let sticky_bin = outside.join("sticky_bin");
        fs::create_dir_all(&ws_bin).unwrap();
        fs::create_dir_all(&safe_bin).unwrap();
        fs::create_dir_all(&ww_bin).unwrap();
        fs::create_dir_all(&sticky_bin).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&safe_bin, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o777)).unwrap();
            fs::set_permissions(&sticky_bin, fs::Permissions::from_mode(0o1777)).unwrap();
        }

        let raw_path = format!(
            ".::./node_modules/.bin:relative/bin:{}:{}:{}:{}:/usr/bin",
            ws_bin.display(),
            ww_bin.display(),
            safe_bin.display(),
            sticky_bin.display(),
        );
        let parent = vec![("PATH".to_string(), raw_path)];
        let scrubbed = scrub_environment(parent, &[], None, std::slice::from_ref(&ws)).unwrap();
        let (_, sanitized_path) = scrubbed
            .iter()
            .find(|(k, _)| k == "PATH")
            .expect("PATH must remain present after sanitization");

        let entries: Vec<PathBuf> = std::env::split_paths(sanitized_path).collect();
        assert!(
            entries.contains(&safe_bin),
            "safe external dir must be kept: {entries:?}"
        );
        assert!(
            entries.contains(&sticky_bin),
            "sticky-bit dir must be kept: {entries:?}"
        );
        assert!(
            entries.contains(&PathBuf::from("/usr/bin")),
            "/usr/bin must be kept: {entries:?}"
        );
        assert!(
            !entries.iter().any(|p| p.as_os_str().is_empty()),
            "empty PATH entry must be stripped"
        );
        assert!(
            !entries.contains(&PathBuf::from(".")),
            "relative `.` must be stripped"
        );
        assert!(
            !entries.contains(&PathBuf::from("./node_modules/.bin")),
            "relative dir must be stripped"
        );
        assert!(
            !entries.contains(&PathBuf::from("relative/bin")),
            "relative dir must be stripped"
        );
        assert!(
            !entries.contains(&ws_bin),
            "in-workspace PATH entry must be stripped"
        );
        #[cfg(unix)]
        assert!(
            !entries.contains(&ww_bin),
            "unsafe non-sticky world-writable PATH dir must be stripped"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&ww_bin, fs::Permissions::from_mode(0o755));
            let _ = fs::set_permissions(&sticky_bin, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn dispatcher_rejects_in_repo_lockfile_in_repo_binary_repo_flag_decoupling_and_sha256_tampering()
     {
        let ws = make_temp_dir("ws");
        let empty_ws = make_temp_dir("empty_ws");
        let outside = make_temp_dir("outside");

        let good_bin = outside.join("trusted_plugin.sh");
        fs::write(&good_bin, "#!/bin/sh\nexit 0\n").unwrap();
        let good_sha = compute_file_sha256(&good_bin).unwrap();

        // 1. Lockfile inside workspace -> REJECT
        let in_repo_lock = ws.join("plugins.lock");
        fs::write(
            &in_repo_lock,
            format!(
                "version = 1\n[plugins.demo]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                good_bin.display(),
                good_sha
            ),
        )
        .unwrap();
        assert!(matches!(
            verify_locked_plugin("demo", &in_repo_lock, &ws),
            Err(DispatchError::Reject(_))
        ));

        // 2. Binary inside workspace -> REJECT even when --workspace points to an unrelated empty dir if --repo points to ws!
        let evil_in_repo_bin = ws.join("evil.sh");
        fs::write(&evil_in_repo_bin, "#!/bin/sh\nexit 0\n").unwrap();
        let evil_sha = compute_file_sha256(&evil_in_repo_bin).unwrap();
        let outside_lock = outside.join("plugins.lock");
        fs::write(
            &outside_lock,
            format!(
                "version = 1\n[plugins.evil]\nbinary = \"{}\"\nsha256 = \"{}\"\n[plugins.good]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                evil_in_repo_bin.display(),
                evil_sha,
                good_bin.display(),
                good_sha
            ),
        )
        .unwrap();
        assert!(matches!(
            verify_locked_plugin("evil", &outside_lock, &ws),
            Err(DispatchError::Reject(_))
        ));
        let decoupled_exit = dispatch_locked_plugin_with_lockfile(
            "evil",
            &["--repo".into(), ws.display().to_string()],
            &empty_ws,
            &outside_lock,
            None,
        );
        assert_eq!(decoupled_exit, ExitCode::from(EXIT_REJECT));

        // 3. Valid external binary + external lockfile + matching SHA-256 -> OK
        assert!(verify_locked_plugin("good", &outside_lock, &ws).is_ok());

        // 4. Tamper with external binary -> SHA-256 mismatch -> REJECT
        fs::write(&good_bin, "#!/bin/sh\necho tampered\n").unwrap();
        assert!(matches!(
            verify_locked_plugin("good", &outside_lock, &ws),
            Err(DispatchError::Reject(_))
        ));

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&empty_ws);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn collect_protected_workspace_roots_always_includes_canonical_cwd_and_repo_flags() {
        let ws = make_temp_dir("cwd_ws");
        let repo_flag = make_temp_dir("cwd_repo_flag");
        let repo_eq = make_temp_dir("cwd_repo_eq");
        let repo_short = make_temp_dir("cwd_repo_short");

        let real_cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        let args = vec![
            "--repo".to_string(),
            repo_flag.display().to_string(),
            format!("--repo={}", repo_eq.display()),
            "-r".to_string(),
            repo_short.display().to_string(),
        ];

        let roots = collect_protected_workspace_roots(&ws, &args);
        assert!(
            roots.contains(&real_cwd),
            "protected roots must ALWAYS include canonicalized CWD `{}`: {:?}",
            real_cwd.display(),
            roots
        );
        assert!(roots.contains(&ws.canonicalize().unwrap()));
        assert!(roots.contains(&repo_flag.canonicalize().unwrap()));
        assert!(roots.contains(&repo_eq.canonicalize().unwrap()));
        assert!(roots.contains(&repo_short.canonicalize().unwrap()));

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&repo_flag);
        let _ = fs::remove_dir_all(&repo_eq);
        let _ = fs::remove_dir_all(&repo_short);
    }

    #[test]
    fn init_default_plugins_lock_rejects_nonexistent_nested_out_inside_cwd() {
        let cwd = std::env::current_dir().unwrap();
        let nested_in_cwd = cwd
            .join("nonexistent-stage2-lock-parent")
            .join("deep")
            .join("plugins.lock");
        assert!(!nested_in_cwd.parent().unwrap().exists());

        let err = init_default_plugins_lock(&nested_in_cwd).unwrap_err();
        assert!(
            matches!(err, DispatchError::Reject(ref msg) if msg.contains("inside current workspace")),
            "expected Reject for non-existent nested path inside CWD, got: {err:?}"
        );
        assert!(
            !cwd.join("nonexistent-stage2-lock-parent").exists(),
            "rejected lock-init must not create directories inside CWD"
        );
    }

    #[test]
    fn init_plugins_lock_prefers_riffty_bin_falls_back_to_local_and_path_and_enforces_security() {
        let ws = make_temp_dir("lock_ws");
        let outside = make_temp_dir("lock_outside");
        let riffty_bin = outside.join("riffty_bin");
        let local_bin = outside.join("local_bin");
        let path_bin = outside.join("path_bin");
        fs::create_dir_all(&riffty_bin).unwrap();
        fs::create_dir_all(&local_bin).unwrap();
        fs::create_dir_all(&path_bin).unwrap();

        // `riffty-ab` exists in both `~/.riffty/bin` and `~/.local/bin` -> must prefer `~/.riffty/bin`
        let ab_riffty = riffty_bin.join("riffty-ab");
        let ab_local = local_bin.join("riffty-ab");
        fs::write(&ab_riffty, "#!/bin/sh\necho riffty-bin\n").unwrap();
        fs::write(&ab_local, "#!/bin/sh\necho local-bin\n").unwrap();

        // `riffty-spec` exists only in `~/.local/bin` -> must fall back to `~/.local/bin`
        let spec_local = local_bin.join("riffty-spec");
        fs::write(&spec_local, "#!/bin/sh\necho spec-local\n").unwrap();

        // `riffty-governor` exists only in `$PATH` -> must fall back to `$PATH`
        let gov_path = path_bin.join("riffty-governor");
        fs::write(&gov_path, "#!/bin/sh\necho gov-path\n").unwrap();

        // World-writable `riffty-e2e` in `~/.riffty/bin` must be skipped (and fall back to safe `local_bin`)
        let e2e_ww = riffty_bin.join("riffty-e2e");
        let e2e_safe = local_bin.join("riffty-e2e");
        fs::write(&e2e_ww, "#!/bin/sh\necho evil\n").unwrap();
        fs::write(&e2e_safe, "#!/bin/sh\necho safe\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&e2e_ww, fs::Permissions::from_mode(0o777)).unwrap();
            fs::set_permissions(&e2e_safe, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&ab_riffty, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&ab_local, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&spec_local, fs::Permissions::from_mode(0o755)).unwrap();
            fs::set_permissions(&gov_path, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // In-workspace binary must NEVER be pinned even if its dir is listed first
        let in_ws_orch = ws.join("riffty-orchestrator");
        fs::write(&in_ws_orch, "#!/bin/sh\necho in-ws\n").unwrap();

        let out_lock = outside.join("new_sub").join("plugins.lock");
        let real_ws = ws.canonicalize().unwrap();
        let search_dirs = vec![
            ws.clone(),
            riffty_bin.clone(),
            local_bin.clone(),
            path_bin.clone(),
        ];

        let count =
            init_plugins_lock_with_dirs(&out_lock, &search_dirs, std::slice::from_ref(&real_ws))
                .expect("lock init outside workspace should succeed");
        assert_eq!(count, 5);

        let parsed = load_and_verify_lockfile(&out_lock, &ws).expect("generated lockfile valid");
        assert_eq!(
            parsed.plugins["ab"].binary,
            ab_riffty.canonicalize().unwrap(),
            "must prefer ~/.riffty/bin over ~/.local/bin"
        );
        assert_eq!(
            parsed.plugins["ab"].sha256,
            compute_file_sha256(&ab_riffty).unwrap()
        );
        assert_eq!(
            parsed.plugins["spec"].binary,
            spec_local.canonicalize().unwrap(),
            "must fall back to ~/.local/bin"
        );
        assert_eq!(
            parsed.plugins["govern"].binary,
            gov_path.canonicalize().unwrap(),
            "must fall back to $PATH"
        );
        assert_eq!(
            parsed.plugins["review"].binary,
            gov_path.canonicalize().unwrap(),
            "review must also pin riffty-governor from $PATH"
        );
        assert_eq!(
            parsed.plugins["review"].default_args,
            vec!["review".to_string()]
        );
        assert!(parsed.plugins["review"].allow_env.is_empty());
        #[cfg(unix)]
        assert_eq!(
            parsed.plugins["e2e"].binary,
            e2e_safe.canonicalize().unwrap(),
            "must skip world-writable binary and use safe fallback"
        );
        assert!(
            !parsed.plugins.contains_key("solve"),
            "must refuse pinning binary inside protected workspace"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&out_lock).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "plugins.lock must have 0600 permissions");
        }

        // Non-existent nested lockfile inside `ws` must be rejected
        let nested_in_ws = ws.join("a").join("b").join("plugins.lock");
        assert!(matches!(
            init_plugins_lock_with_dirs(&nested_in_ws, &search_dirs, &[real_ws]),
            Err(DispatchError::Reject(_))
        ));

        // verify_all_locked_plugins must also enforce CWD containment even when workspace_root is an unrelated temp dir
        let unrelated_ws = make_temp_dir("unrelated_status_ws");
        let real_cwd = std::env::current_dir().unwrap().canonicalize().unwrap();
        let in_cwd_binary = real_cwd.join("Cargo.toml");
        if in_cwd_binary.is_file() {
            let cwd_sha = compute_file_sha256(&in_cwd_binary).unwrap();
            let bad_lock = outside.join("cwd_escape.lock");
            fs::write(
                &bad_lock,
                format!(
                    "version = 1\n[plugins.evil_cwd]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                    in_cwd_binary.display(),
                    cwd_sha
                ),
            )
            .unwrap();
            let (verified, failures) =
                verify_all_locked_plugins(&bad_lock, &unrelated_ws).expect("loads external lock");
            assert_eq!(verified, 0);
            assert_eq!(
                failures.len(),
                1,
                "status verification must reject binary inside CWD even when workspace_root is unrelated"
            );
        }
        let _ = fs::remove_dir_all(&unrelated_ws);

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&outside);
    }

    #[cfg(unix)]
    #[test]
    fn dispatcher_rejects_world_writable_parent_dir_without_sticky_bit_but_allows_sticky_parent() {
        use std::os::unix::fs::PermissionsExt;

        let ws = make_temp_dir("ww_parent_ws");
        let outside = make_temp_dir("ww_parent_outside");

        // 1. Unsafe world-writable parent dir (0o777, no sticky bit) containing a 0o755 binary
        let unsafe_dir = outside.join("unsafe_dir");
        fs::create_dir_all(&unsafe_dir).unwrap();
        let bin_in_unsafe = unsafe_dir.join("plugin.sh");
        fs::write(&bin_in_unsafe, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin_in_unsafe, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o777)).unwrap();
        let bin_sha = compute_file_sha256(&bin_in_unsafe).unwrap();

        let safe_lock_dir = outside.join("safe_lock_dir");
        fs::create_dir_all(&safe_lock_dir).unwrap();
        fs::set_permissions(&safe_lock_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let lock_for_unsafe_bin = safe_lock_dir.join("plugins.lock");
        fs::write(
            &lock_for_unsafe_bin,
            format!(
                "version = 1\n[plugins.unsafe_bin]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                bin_in_unsafe.display(),
                bin_sha
            ),
        )
        .unwrap();
        fs::set_permissions(&lock_for_unsafe_bin, fs::Permissions::from_mode(0o600)).unwrap();

        let err = verify_locked_plugin("unsafe_bin", &lock_for_unsafe_bin, &ws).unwrap_err();
        assert!(
            matches!(err, DispatchError::Reject(ref msg) if msg.contains("world-writable without sticky bit")),
            "expected parent-dir world-writable rejection for binary, got: {err:?}"
        );

        // 2. Lockfile itself inside an unsafe world-writable parent dir (0o777, no sticky bit) -> REJECT
        let lock_in_unsafe_dir = unsafe_dir.join("plugins.lock");
        fs::write(
            &lock_in_unsafe_dir,
            format!(
                "version = 1\n[plugins.unsafe_bin]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                bin_in_unsafe.display(),
                bin_sha
            ),
        )
        .unwrap();
        fs::set_permissions(&lock_in_unsafe_dir, fs::Permissions::from_mode(0o600)).unwrap();
        let err_lock = load_and_verify_lockfile(&lock_in_unsafe_dir, &ws).unwrap_err();
        assert!(
            matches!(err_lock, DispatchError::Reject(ref msg) if msg.contains("world-writable without sticky bit")),
            "expected parent-dir world-writable rejection for lockfile, got: {err_lock:?}"
        );

        // 3. Sticky-bit world-writable parent dir (0o1777, like /tmp) containing 0o755 binary + 0o600 lockfile -> OK
        let sticky_dir = outside.join("sticky_dir");
        fs::create_dir_all(&sticky_dir).unwrap();
        let bin_in_sticky = sticky_dir.join("sticky_plugin.sh");
        fs::write(&bin_in_sticky, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin_in_sticky, fs::Permissions::from_mode(0o755)).unwrap();
        let sticky_sha = compute_file_sha256(&bin_in_sticky).unwrap();
        let lock_in_sticky = sticky_dir.join("plugins.lock");
        fs::write(
            &lock_in_sticky,
            format!(
                "version = 1\n[plugins.sticky_ok]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                bin_in_sticky.display(),
                sticky_sha
            ),
        )
        .unwrap();
        fs::set_permissions(&lock_in_sticky, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o1777)).unwrap();

        assert!(
            verify_locked_plugin("sticky_ok", &lock_in_sticky, &ws).is_ok(),
            "sticky-bit parent directory (0o1777) should be allowed when files are not world-writable"
        );

        // 4. Unsafe world-writable GRANDPARENT dir (0o777, no sticky bit) containing a 0o755 child dir and 0o755 binary -> REJECT
        let unsafe_grandparent = outside.join("unsafe_grandparent");
        let safe_child = unsafe_grandparent.join("safe_child");
        fs::create_dir_all(&safe_child).unwrap();
        let bin_in_grandchild = safe_child.join("grandchild_plugin.sh");
        fs::write(&bin_in_grandchild, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&bin_in_grandchild, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&safe_child, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&unsafe_grandparent, fs::Permissions::from_mode(0o777)).unwrap();
        let grandchild_sha = compute_file_sha256(&bin_in_grandchild).unwrap();
        let lock_for_grandchild = safe_lock_dir.join("grandchild.lock");
        fs::write(
            &lock_for_grandchild,
            format!(
                "version = 1\n[plugins.grandchild]\nbinary = \"{}\"\nsha256 = \"{}\"\n",
                bin_in_grandchild.display(),
                grandchild_sha
            ),
        )
        .unwrap();
        fs::set_permissions(&lock_for_grandchild, fs::Permissions::from_mode(0o600)).unwrap();

        let err_grandparent =
            verify_locked_plugin("grandchild", &lock_for_grandchild, &ws).unwrap_err();
        assert!(
            matches!(err_grandparent, DispatchError::Reject(ref msg) if msg.contains("world-writable without sticky bit")),
            "expected grandparent-dir world-writable rejection, got: {err_grandparent:?}"
        );

        let _ = fs::set_permissions(&unsafe_grandparent, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&unsafe_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::set_permissions(&sticky_dir, fs::Permissions::from_mode(0o755));
        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn init_plugins_lock_pins_replay_command_pointing_to_riffty_orchestrator() {
        let ws = make_temp_dir("replay_ws");
        let outside = make_temp_dir("replay_outside");
        let bin_dir = outside.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let orch_bin = bin_dir.join("riffty-orchestrator");
        fs::write(&orch_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&orch_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let out_lock = outside.join("plugins.lock");
        let real_ws = ws.canonicalize().unwrap();
        let count = init_plugins_lock_with_dirs(&out_lock, &[bin_dir], &[real_ws])
            .expect("lock init should pin orchestrator subcommands including replay");
        assert_eq!(count, 4); // solve, resume, ledger, replay

        let parsed = load_and_verify_lockfile(&out_lock, &ws).expect("lockfile valid");
        let replay = parsed.plugins.get("replay").expect("replay plugin pinned");
        assert_eq!(replay.binary, orch_bin.canonicalize().unwrap());
        assert_eq!(replay.default_args, vec!["replay".to_string()]);
        assert_eq!(replay.allow_env, vec!["JAVA_HOME".to_string()]);

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn init_plugins_lock_pins_review_command_pointing_to_riffty_governor() {
        let ws = make_temp_dir("review_ws");
        let outside = make_temp_dir("review_outside");
        let bin_dir = outside.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let gov_bin = bin_dir.join("riffty-governor");
        fs::write(&gov_bin, "#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&gov_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let out_lock = outside.join("plugins.lock");
        let real_ws = ws.canonicalize().unwrap();
        let count = init_plugins_lock_with_dirs(&out_lock, &[bin_dir], &[real_ws])
            .expect("lock init should pin governor subcommands including review");
        assert_eq!(count, 2); // govern, review

        let parsed = load_and_verify_lockfile(&out_lock, &ws).expect("lockfile valid");
        let review = parsed.plugins.get("review").expect("review plugin pinned");
        assert_eq!(review.binary, gov_bin.canonicalize().unwrap());
        assert_eq!(review.sha256, compute_file_sha256(&gov_bin).unwrap());
        assert_eq!(review.default_args, vec!["review".to_string()]);
        assert!(review.allow_env.is_empty());

        let _ = fs::remove_dir_all(&ws);
        let _ = fs::remove_dir_all(&outside);
    }
}
