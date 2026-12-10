use clap::{Args, Subcommand, ValueEnum};
use riffty_adapter_plugin::{
    cached_java_sidecar_dir, clean_java_sidecar_cache, current_target_triple,
    discover_java_sidecar_bundle, hydrate_java_sidecar, verify_jar_sha256,
};

#[derive(Debug, Args)]
pub struct PluginArgs {
    #[command(subcommand)]
    pub command: PluginSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum PluginSubcommand {
    /// Pre-hydrate a verified self-contained language runtime sidecar (for offline / air-gapped CI)
    Install(PluginInstallArgs),
    /// Show status and SHA-256 verification of bundled / cached language runtimes
    Status,
    /// Remove cached lazily hydrated language runtime sidecars
    Clean,
    /// Pin installed platform binaries in out-of-repo `~/.riffty/plugins.lock` with SHA-256 digests
    /// and optional detached Ed25519 signature (`<lockfile>.sig`)
    LockInit {
        /// Optional custom out-of-repo lockfile path (defaults to `~/.riffty/plugins.lock`)
        #[arg(long)]
        out: Option<std::path::PathBuf>,
        /// Sign the generated lockfile with an out-of-repo Ed25519 PKCS#8 private key PEM
        #[arg(long)]
        sign_key: Option<std::path::PathBuf>,
        /// Generate an out-of-repo Ed25519 keypair (`~/.riffty/plugins.key` `0600` + `.pub` SPKI PEM)
        /// if missing and sign `<lockfile>` -> `<lockfile>.sig` (`0600`)
        #[arg(long)]
        generate_key: bool,
    },
}

/// Verified Tier-2 language runtime sidecar targets (separate from external orchestrator plugins).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RuntimeSidecarTarget {
    #[value(name = "java-tier2", alias = "java")]
    JavaTier2,
}

#[derive(Debug, Args)]
pub struct PluginInstallArgs {
    /// Language runtime sidecar to install (`java-tier2`, alias `java`)
    #[arg(value_enum)]
    pub target: RuntimeSidecarTarget,

    /// Re-download and re-verify even if already cached
    #[arg(long)]
    pub force: bool,
}

pub fn run_plugin(args: PluginArgs) -> Result<(), String> {
    match args.command {
        PluginSubcommand::Install(install) => match install.target {
            RuntimeSidecarTarget::JavaTier2 => {
                let version = env!("CARGO_PKG_VERSION");
                let triple = current_target_triple()?;
                eprintln!("riffty: hydrating verified riffty-java v{version} ({triple})...");
                let bundle = hydrate_java_sidecar(version, install.force)?;
                println!("Installed riffty-java v{version} ({triple})");
                println!("  java_bin:   {}", bundle.java_bin.display());
                println!("  runner_jar: {}", bundle.runner_jar.display());
                println!("  sha256:     {} (VERIFIED)", bundle.expected_sha256);
                if let Some((ref aot, ref sha)) = bundle.aot_cache {
                    println!(
                        "  aot_cache:  {} ({})",
                        aot.display(),
                        &sha[..12.min(sha.len())]
                    );
                }
                Ok(())
            }
        },
        PluginSubcommand::Status => {
            let version = env!("CARGO_PKG_VERSION");
            println!("riffty v{version} language runtimes:");
            println!("  python (Tier 1+2): built-in pure Rust (ruff-ast + ty)");
            println!("  jsts   (Tier 1+2): built-in pure Rust (oxc + tsrs)");
            println!("  java   (Tier 1):   built-in pure Rust (tree-sitter-java)");
            match discover_java_sidecar_bundle() {
                Some(bundle) => {
                    let integrity =
                        match verify_jar_sha256(&bundle.runner_jar, &bundle.expected_sha256) {
                            Ok(()) => "SHA-256 OK",
                            Err(_) => "SHA-256 MISMATCH",
                        };
                    println!("  java   (Tier 2):   READY ({integrity})");
                    println!("    java_bin:   {}", bundle.java_bin.display());
                    println!("    runner_jar: {}", bundle.runner_jar.display());
                    if let Some((ref aot, _)) = bundle.aot_cache {
                        println!("    aot_cache:  {}", aot.display());
                    }
                }
                None => {
                    let cache_hint = cached_java_sidecar_dir(version)
                        .map(|p| p.display().to_string())
                        .unwrap_or_else(|| "~/.cache/riffty/plugins/riffty-java".to_string());
                    println!(
                        "  java   (Tier 2):   NOT HYDRATED (auto-downloads on first .java check, or run `riffty runtime install java-tier2`)"
                    );
                    println!("    cache_dir:  {cache_hint}");
                }
            }
            Ok(())
        }
        PluginSubcommand::Clean => {
            match clean_java_sidecar_cache()? {
                Some(removed) => println!(
                    "Removed cached language runtime sidecars at {}",
                    removed.display()
                ),
                None => println!("No cached language runtime sidecars to remove."),
            }
            Ok(())
        }
        PluginSubcommand::LockInit {
            out,
            sign_key,
            generate_key,
        } => {
            let lock_path = match out {
                Some(p) => p,
                None => crate::dispatcher::default_lockfile_path().map_err(|e| e.to_string())?,
            };
            let summary = crate::dispatcher::init_default_plugins_lock_with_signing(
                &lock_path,
                sign_key.as_deref(),
                generate_key,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "Pinned {} verified platform binary entry(ies) into {}",
                summary.count,
                lock_path.display()
            );
            if let Some(sig_path) = summary.sig_path {
                println!(
                    "  ed25519_sig: {} ({})",
                    sig_path.display(),
                    summary.fingerprint.as_deref().unwrap_or("VERIFIED")
                );
            }
            if let Some(pub_path) = summary.pub_path {
                println!("  ed25519_pub: {}", pub_path.display());
            }
            if let Some(key_path) = summary.key_path {
                println!("  ed25519_key: {}", key_path.display());
            }
            Ok(())
        }
    }
}
