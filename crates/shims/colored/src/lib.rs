//! Clean-room Apache-2.0 minimal `colored::control` shim for `ty_site_packages`.
//!
//! Implements `NO_COLOR`, `CLICOLOR`, and `CLICOLOR_FORCE` terminal color policy
//! using only the Rust standard library (zero external dependencies, zero copyleft).

pub mod control {
    use std::io::IsTerminal;

    /// Global colorization controller matching the `colored::control::ShouldColorize` surface
    /// queried by `ty_site_packages`.
    #[derive(Debug, Clone, Copy)]
    pub struct ShouldColorize;

    /// Singleton colorization policy probe.
    pub static SHOULD_COLORIZE: ShouldColorize = ShouldColorize;

    impl ShouldColorize {
        /// Returns `true` when ANSI color output should be enabled for the current process.
        #[must_use]
        pub fn should_colorize(&self) -> bool {
            let clicolor_force = std::env::var("CLICOLOR_FORCE").ok();
            let no_color = std::env::var("NO_COLOR").ok();
            let clicolor = std::env::var("CLICOLOR").ok();
            let is_tty = std::io::stdout().is_terminal();
            should_colorize_with(
                clicolor_force.as_deref(),
                no_color.as_deref(),
                clicolor.as_deref(),
                is_tty,
            )
        }
    }

    #[must_use]
    pub(crate) fn should_colorize_with(
        clicolor_force: Option<&str>,
        no_color: Option<&str>,
        clicolor: Option<&str>,
        is_tty: bool,
    ) -> bool {
        if let Some(force) = clicolor_force
            && !force.is_empty()
            && force != "0"
        {
            return true;
        }
        if let Some(nc) = no_color
            && !nc.is_empty()
        {
            return false;
        }
        if let Some(cc) = clicolor
            && cc == "0"
        {
            return false;
        }
        is_tty
    }

    #[cfg(test)]
    mod tests {
        use super::should_colorize_with;

        #[test]
        fn respects_clicolor_force_no_color_clicolor_and_tty() {
            assert!(should_colorize_with(Some("1"), Some("1"), Some("0"), false));
            assert!(!should_colorize_with(Some("0"), Some("1"), None, true));
            assert!(!should_colorize_with(None, Some("1"), None, true));
            assert!(should_colorize_with(None, Some(""), None, true));
            assert!(!should_colorize_with(None, None, Some("0"), true));
            assert!(should_colorize_with(None, None, Some("1"), true));
            assert!(!should_colorize_with(None, None, Some("1"), false));
            assert!(should_colorize_with(None, None, None, true));
            assert!(!should_colorize_with(None, None, None, false));
        }
    }
}
