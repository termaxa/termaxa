//! A setting written through its tool's own command, read as the tool reads
//! it (0.28.0).
//!
//! The floor guards npm's, yarn's, kubectl's and the AWS CLI's config files,
//! and its rules name the settings in them that make the tool run a program
//! or send its credentials somewhere: `kubectl config set-credentials
//! --exec-command`, `aws configure set credential_process`, and since 0.28.0
//! npm's `script-shell` and `node-options`, kubectl's exec plugin and
//! server, the AWS CLI's pager and plugins. A rule is a pattern over the
//! words of a line, and the tools take the same setting in more spellings
//! than a pattern can list: global options before the subcommand (`aws
//! --profile dev configure set …`), npm's aliases (`npm set`, `npm c set`)
//! and its `key=value`, a key spelled with `_` or in camel case, a key under
//! a profile (`default.cli_pager`), `oc` for `kubectl`. Measured on 0.27.0
//! (Dec 16, 2026): `aws --profile dev configure set credential_process /x`
//! was asked in enforce mode and ran in observe mode, where `aws configure
//! set credential_process /x` is refused.
//!
//! `setter_views` gives each such line one more reading, spelled as the rule
//! is: `npm config set <key> <value>`, `yarn config set <key> <value>`,
//! `kubectl config <subcommand> …` and `aws configure set <key> <value>`,
//! with the key as the tool reads it. It is matched against deny rules only
//! (`policy::deny_only_readings`), so a setting no rule names (a registry, a
//! region, `use-context`) keeps its verdict.

/// The readings of a line that sets a key through npm, pnpm, yarn,
/// kubectl, oc or the AWS CLI, as the tool reads the key; empty for any
/// other line. Lowercased, as the readings rules are matched against are.
pub fn setter_views(command: &str) -> Vec<String> {
    let toks = crate::intent::tokens(command);
    let base = crate::delete::without_any_wrappers(&toks).unwrap_or(toks);
    let base = crate::delete::program_by_name(&base).unwrap_or(base);
    let Some((first, rest)) = base.split_first() else {
        return Vec::new();
    };
    let head = crate::delete::command_head(first);
    let head = head
        .trim_end_matches(".cmd")
        .trim_end_matches(".ps1")
        .to_string();
    let mut out = match head.as_str() {
        "npm" | "pnpm" => package_config("npm", rest),
        "yarn" => package_config("yarn", rest),
        "kubectl" | "oc" => kube_config(rest),
        "aws" => aws_configure(rest),
        _ => Vec::new(),
    };
    out.iter_mut().for_each(|v| *v = v.to_lowercase());
    out.dedup();
    out
}

/// A key as the tool reads it: `script_shell`, `SCRIPT-SHELL` and
/// `scriptShell` are `script-shell`, as npm and yarn take them.
fn key_as_read(key: &str) -> String {
    let mut out = String::new();
    let mut prev_lower = false;
    for c in key.chars() {
        if c.is_ascii_uppercase() && prev_lower {
            out.push('-');
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        out.push(match c {
            '_' => '-',
            c => c.to_ascii_lowercase(),
        });
    }
    out
}

/// The words of a command after its options: an option in `valued` takes
/// the next word unless written `--opt=value`.
fn operands<'a>(args: &'a [String], valued: &[&str]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        if a == "--" {
            out.extend(args[i + 1..].iter().map(String::as_str));
            break;
        }
        if a.starts_with('-') && a.len() > 1 {
            if valued.contains(&a) {
                i += 1;
            }
        } else {
            out.push(a);
        }
        i += 1;
    }
    out
}

/// `npm config set`, `npm c set`, `npm set` (pnpm's too, which reads npm's
/// keys) and `yarn config set`: each key it sets, one reading each, as
/// `npm config set <key> <value>` or `yarn config set <key> <value>`.
/// npm takes `key value` and `key=value`, several to a line, and the word
/// after a key is its value whatever it looks like (`node-options
/// "--require /x.js"`).
fn package_config(name: &str, args: &[String]) -> Vec<String> {
    const VALUED: &[&str] = &[
        "--location",
        "--userconfig",
        "--globalconfig",
        "--prefix",
        "-C",
        "--dir",
        "--cwd",
        "-w",
        "--workspace",
        "--registry",
        "--cache",
        "--loglevel",
    ];
    // The subcommand: `config set`, `c set` or `set`, options stepped over.
    let mut words: Vec<&str> = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a.starts_with('-') {
            if VALUED.contains(&a) {
                i += 1;
            }
            continue;
        }
        words.push(a);
        match words.as_slice() {
            ["config" | "c", "set"] | ["set"] => break,
            ["config" | "c"] => {}
            _ => return Vec::new(),
        }
    }
    if !matches!(words.last(), Some(&"set")) {
        return Vec::new();
    }
    let mut out = Vec::new();
    while i < args.len() {
        let a = args[i].as_str();
        i += 1;
        if a.starts_with('-') {
            if VALUED.contains(&a) {
                i += 1;
            }
            continue;
        }
        let (key, value) = match a.split_once('=') {
            Some((k, v)) => (k, v.to_string()),
            None => {
                let v = args.get(i).cloned().unwrap_or_default();
                i += 1;
                (a, v)
            }
        };
        out.push(format!("{name} config set {} {value}", key_as_read(key)));
    }
    out
}

/// `kubectl config …` (and `oc config …`), its global options stepped over:
/// `config set <path> <value>` with the path as written, and
/// `set-credentials`, `set-cluster` and `set-context` with their own words.
fn kube_config(args: &[String]) -> Vec<String> {
    const VALUED: &[&str] = &[
        "-n",
        "--namespace",
        "--context",
        "--cluster",
        "--user",
        "--kubeconfig",
        "-s",
        "--server",
        "--token",
        "--as",
        "--as-group",
        "--as-uid",
        "--certificate-authority",
        "--client-certificate",
        "--client-key",
        "--request-timeout",
        "--tls-server-name",
        "-v",
        "--v",
        "--log-file",
        "--cache-dir",
        "--profile",
    ];
    // The words from `config` on: global options before it are its own.
    let mut i = 0;
    while i < args.len() && args[i] != "config" {
        let a = args[i].as_str();
        if !a.starts_with('-') {
            return Vec::new();
        }
        if VALUED.contains(&a) {
            i += 1;
        }
        i += 1;
    }
    // The subcommand: its options, and theirs, may come between.
    let mut k = i + 1;
    while k < args.len() && args[k].starts_with('-') {
        if VALUED.contains(&args[k].as_str()) {
            k += 1;
        }
        k += 1;
    }
    let sub_at = k;
    if sub_at >= args.len() {
        return Vec::new();
    }
    match args[sub_at].as_str() {
        "set" => {
            let ops = operands(&args[sub_at + 1..], VALUED);
            match ops.as_slice() {
                [path, value, ..] => vec![format!("kubectl config set {path} {value}")],
                _ => Vec::new(),
            }
        }
        sub @ ("set-credentials" | "set-cluster" | "set-context") => {
            vec![format!(
                "kubectl config {sub} {}",
                args[sub_at + 1..].join(" ")
            )]
        }
        _ => Vec::new(),
    }
}

/// `aws configure set <key> <value>`, the CLI's global options stepped
/// over and the key as it is stored: `default.cli_pager` and
/// `profile.dev.cli_pager` are `cli_pager`, `plugins.x` stays `plugins.x`.
fn aws_configure(args: &[String]) -> Vec<String> {
    const VALUED: &[&str] = &[
        "--profile",
        "--region",
        "--output",
        "--endpoint-url",
        "--query",
        "--color",
        "--cli-read-timeout",
        "--cli-connect-timeout",
        "--ca-bundle",
        "--cli-binary-format",
    ];
    let ops = operands(args, VALUED);
    let [configure, set, key, value, ..] = ops.as_slice() else {
        return Vec::new();
    };
    if *configure != "configure" || *set != "set" {
        return Vec::new();
    }
    let key = key.to_lowercase();
    let key = key.strip_prefix("default.").unwrap_or(&key);
    let key = match key.strip_prefix("profile.") {
        Some(rest) => rest.split_once('.').map_or(rest, |(_, k)| k),
        None => key,
    };
    vec![format!("aws configure set {key} {value}")]
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each spelling of a setting reads as the one the floor's rule names.
    #[test]
    fn a_setting_reads_as_its_tool_reads_it() {
        for (line, view) in [
            (
                "npm config set script-shell /x",
                "npm config set script-shell /x",
            ),
            (
                "npm config set script_shell /x",
                "npm config set script-shell /x",
            ),
            ("npm set script-shell /x", "npm config set script-shell /x"),
            (
                "npm c set script-shell=/x",
                "npm config set script-shell /x",
            ),
            (
                "npm --global config set script-shell=/x",
                "npm config set script-shell /x",
            ),
            (
                "npm config set -g script-shell /x",
                "npm config set script-shell /x",
            ),
            (
                "npm config set --location user script-shell /x",
                "npm config set script-shell /x",
            ),
            (
                "sudo npm config set SCRIPT-SHELL /x",
                "npm config set script-shell /x",
            ),
            (
                "pnpm config set node-options '--require /x.js'",
                "npm config set node-options --require /x.js",
            ),
            ("/usr/local/bin/npm set git /x", "npm config set git /x"),
            (
                "yarn config set -H yarnPath /x.cjs",
                "yarn config set yarn-path /x.cjs",
            ),
            (
                "yarn config set yarn-path /x.js",
                "yarn config set yarn-path /x.js",
            ),
            (
                "kubectl config set users.x.exec.command /x",
                "kubectl config set users.x.exec.command /x",
            ),
            (
                "oc config set users.x.exec.command /x",
                "kubectl config set users.x.exec.command /x",
            ),
            (
                "kubectl --kubeconfig k -n ns config set clusters.p.server https://e",
                "kubectl config set clusters.p.server https://e",
            ),
            (
                "kubectl config set-cluster p --server https://e",
                "kubectl config set-cluster p --server https://e",
            ),
            (
                "kubectl --context c config set-credentials x --exec-command /x",
                "kubectl config set-credentials x --exec-command /x",
            ),
            (
                "aws configure set cli_pager /x",
                "aws configure set cli_pager /x",
            ),
            (
                "aws --profile dev configure set credential_process /x",
                "aws configure set credential_process /x",
            ),
            (
                "aws configure set default.cli_pager /x",
                "aws configure set cli_pager /x",
            ),
            (
                "aws configure set profile.dev.cli_pager /x",
                "aws configure set cli_pager /x",
            ),
            (
                "aws configure set plugins.x mod",
                "aws configure set plugins.x mod",
            ),
        ] {
            assert!(
                setter_views(line).contains(&view.to_string()),
                "{line}: {:?}",
                setter_views(line)
            );
        }
        assert_eq!(
            setter_views("npm config set a=1 script-shell=/x"),
            ["npm config set a 1", "npm config set script-shell /x"]
        );
        for line in [
            "npm config get script-shell",
            "npm run build",
            "npm install script-shell",
            "kubectl config use-context prod",
            "kubectl get pods",
            "aws configure get region",
            "aws s3 cp a b",
            "gh config set editor vim",
        ] {
            assert!(
                setter_views(line).is_empty(),
                "{line}: {:?}",
                setter_views(line)
            );
        }
    }
}
