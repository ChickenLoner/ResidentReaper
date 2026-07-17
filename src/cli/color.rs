//! Minimal ANSI coloring for status output on stderr.
//!
//! Color is applied only when stderr is a terminal and `NO_COLOR` is unset
//! (see <https://no-color.org/>), so piped/redirected output stays clean.

use std::io::IsTerminal;

const RED: &str = "\x1b[1;31m";
const YELLOW: &str = "\x1b[1;33m";
const GREEN: &str = "\x1b[1;32m";
const RESET: &str = "\x1b[0m";

fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none() && std::io::stderr().is_terminal()
}

/// Print `Error: <msg>` to stderr, in bold red when coloring is enabled.
pub fn error(msg: &str) {
    if use_color() {
        eprintln!("{RED}Error:{RESET} {msg}");
    } else {
        eprintln!("Error: {msg}");
    }
}

/// Print `Warning: <msg>` to stderr, in bold yellow when coloring is enabled.
pub fn warn(msg: &str) {
    if use_color() {
        eprintln!("{YELLOW}Warning:{RESET} {msg}");
    } else {
        eprintln!("Warning: {msg}");
    }
}

/// Print a success line to stderr, in bold green when coloring is enabled.
pub fn success(msg: &str) {
    if use_color() {
        eprintln!("{GREEN}{msg}{RESET}");
    } else {
        eprintln!("{msg}");
    }
}
