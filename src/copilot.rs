//! Where Copilot CLI keeps what decides whether the gate's hook runs, and
//! where it takes agents from (read in its own help and measured on 1.0.129,
//! Dec 25, 2026).
//!
//! A repository's hooks run only in a folder the person has said they trust.
//! Copilot asks when a session begins in one it does not know. `copilot -p`
//! asks nobody: it says on its error output that it skipped the hooks, and
//! runs every command the agent asks for without them (`-p` loads a
//! repository's hooks at all since 1.0.49, and says so since 1.0.107).

use std::path::{Path, PathBuf};

/// The person's Copilot CLI directory: `$COPILOT_HOME`, or `~/.copilot`.
fn home() -> Option<PathBuf> {
    crate::protect::moved_to("COPILOT_HOME")
        .or_else(|| crate::delete::home_dir().map(|h| h.join(".copilot")))
}

/// Whether `dir`, or a directory above it, is among the folders Copilot was
/// told to trust. `None` where its file of them is there and cannot be read.
pub fn trusts(dir: &Path) -> Option<bool> {
    let file = home()?.join("config.json");
    if !file.is_file() {
        return Some(false);
    }
    // JSON under two lines of comment.
    let text: String = std::fs::read_to_string(&file)
        .ok()?
        .trim_start_matches('\u{feff}')
        .lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect();
    let config: serde_json::Value = serde_json::from_str(&text).ok()?;
    let real = |p: &Path| p.canonicalize().unwrap_or_else(|_| p.to_path_buf());
    let dir = real(dir);
    Some(
        config
            .get("trustedFolders")
            .and_then(|f| f.as_array())
            .into_iter()
            .flatten()
            .filter_map(|f| f.as_str())
            .any(|f| dir.starts_with(real(Path::new(f)))),
    )
}

/// Every directory Copilot CLI takes agents from for a session in `cwd`:
/// `.github` and `.claude` there and in each directory above it up to the
/// checkout's root, and the person's own.
pub fn agent_dirs(cwd: &Path) -> Vec<PathBuf> {
    let root = crate::paths::watch_root(cwd);
    let mut dirs = Vec::new();
    for dir in cwd.ancestors() {
        dirs.push(dir.join(".github"));
        dirs.push(dir.join(".claude"));
        if dir == root {
            break;
        }
    }
    dirs.extend(home());
    dirs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_trusted_with_the_one_above_it() {
        let mut env = crate::testutil::TestEnv::new("copilot-trust");
        let root = env.root().to_path_buf();
        let kept = root.join("copilot-home");
        env.set_var("COPILOT_HOME", &kept);
        let (proj, sub, other) = (root.join("proj"), root.join("proj/sub"), root.join("other"));
        for dir in [&kept, &sub, &other] {
            std::fs::create_dir_all(dir).unwrap();
        }
        assert_eq!(trusts(&proj), Some(false), "Copilot was never used here");
        let said = serde_json::json!({ "trustedFolders": [proj.display().to_string()] });
        let write = |text: &str| std::fs::write(kept.join("config.json"), text).unwrap();
        write(&format!("// Managed automatically.\n{said}\n"));
        assert_eq!(trusts(&proj), Some(true));
        assert_eq!(trusts(&sub), Some(true));
        assert_eq!(trusts(&other), Some(false));
        write("{ not JSON");
        assert_eq!(trusts(&proj), None);
        write("{}");
        assert_eq!(trusts(&proj), Some(false));
    }
}
