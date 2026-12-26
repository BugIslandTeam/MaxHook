use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::OnceLock;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

pub mod path_scope {
    pub const SYSTEM: &str = "system";
    pub const PROGRAM_FILES: &str = "program_files";
    pub const USER: &str = "user";
    pub const OTHER: &str = "other";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PathScope {
    Other,
    User,
    ProgramFiles,
    System,
}

impl PathScope {
    const fn as_str(self) -> &'static str {
        match self {
            Self::System => path_scope::SYSTEM,
            Self::ProgramFiles => path_scope::PROGRAM_FILES,
            Self::User => path_scope::USER,
            Self::Other => path_scope::OTHER,
        }
    }
}

const SCOPE_RULES: [(&str, PathScope); 4] = [
    ("windows", PathScope::System),
    ("program files", PathScope::ProgramFiles),
    ("program files (x86)", PathScope::ProgramFiles),
    ("users", PathScope::User),
];

const SEPARATOR_PAIRS: [(char, char); 4] = [('\\', '\\'), ('/', '/'), ('\\', '/'), ('/', '\\')];

const SYSTEM_ROOT_PREFIXES: [&[u8]; 4] = [
    b"\\systemroot\\",
    b"/systemroot/",
    b"\\systemroot/",
    b"/systemroot\\",
];

struct ScopeClassifier {
    automaton: AhoCorasick,
    scopes: Vec<PathScope>,
}

fn scope_classifier() -> &'static ScopeClassifier {
    static CLASSIFIER: OnceLock<ScopeClassifier> = OnceLock::new();
    CLASSIFIER.get_or_init(|| {
        let (patterns, scopes): (Vec<String>, Vec<PathScope>) = SCOPE_RULES
            .into_iter()
            .flat_map(|(segment, scope)| {
                SEPARATOR_PAIRS
                    .into_iter()
                    .map(move |(lead, trail)| (format!("{lead}{segment}{trail}"), scope))
            })
            .unzip();
        let automaton = AhoCorasickBuilder::new()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .expect("static path scope patterns are valid");
        ScopeClassifier { automaton, scopes }
    })
}

fn starts_with_system_root(trimmed: &[u8]) -> bool {
    SYSTEM_ROOT_PREFIXES.iter().any(|prefix| {
        trimmed.len() >= prefix.len() && trimmed[..prefix.len()].eq_ignore_ascii_case(prefix)
    })
}

#[must_use]
pub fn classify_path_scope(path: &str) -> &'static str {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return PathScope::Other.as_str();
    }
    if starts_with_system_root(trimmed.as_bytes()) {
        return PathScope::System.as_str();
    }

    let classifier = scope_classifier();
    classifier
        .automaton
        .find_overlapping_iter(trimmed)
        .map(|m| classifier.scopes[m.pattern().as_usize()])
        .max()
        .unwrap_or(PathScope::Other)
        .as_str()
}

fn non_empty_env(name: &str) -> Option<OsString> {
    std::env::var_os(name).filter(|v| !v.is_empty())
}

fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        non_empty_env("USERPROFILE")
            .map(PathBuf::from)
            .or_else(|| {
                let mut combined = non_empty_env("HOMEDRIVE")?;
                combined.push(non_empty_env("HOMEPATH")?);
                Some(PathBuf::from(combined))
            })
            .or_else(|| non_empty_env("HOME").map(PathBuf::from))
    }

    #[cfg(not(windows))]
    {
        non_empty_env("HOME").map(PathBuf::from)
    }
}

#[must_use]
pub fn desktop_dir() -> Option<PathBuf> {
    user_home_dir().map(|home| home.join("Desktop"))
}
