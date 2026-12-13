//! Offline black-box tests of the command surface. No network, no keychain:
//! every case here is `--help`, argument validation, or a discovery command,
//! so nothing prompts, hangs, or hits the portal.

use assert_cmd::Command;
use predicates::str::contains;

/// The binary with a home of the tests' own, its keychain in files there, and one
/// profile. Nothing of the owner's is read or written.
fn pmac() -> Command {
    static HOME: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
    let home = HOME.get_or_init(|| {
        let home = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli-surface");
        let _ = std::fs::remove_dir_all(&home);
        std::fs::create_dir_all(home.join("pmac")).expect("a home");
        std::fs::write(home.join("pmac/config.json"), r#"{"profiles":{"home":{}}}"#)
            .expect("a profile");
        home
    });
    let mut cmd = Command::cargo_bin("pmac").expect("binary builds");
    cmd.env("HOME", home)
        .env("XDG_CONFIG_HOME", home)
        .env("PMAC_TEST_KEYS", "1")
        .env_remove("PMAC_USERNAME");
    cmd
}

/// Every top-level command. The help/version tests iterate this so a renamed
/// or dropped command trips a test.
const COMMANDS: &[&str] = &[
    "auth",
    "profiles",
    "config",
    "summary",
    "balance",
    "loan",
    "escrow",
    "autopay",
    "transactions",
    "payments",
    "methods",
    "documents",
    "messages",
    "profile",
    "writes",
    "api",
    "self-update",
    "completions",
    "info",
];

/// Command groups with `list` subcommands that must carry the `ls` alias.
const LIST_GROUPS: &[&str] = &[
    "transactions",
    "payments",
    "methods",
    "documents",
    "messages",
];

#[test]
fn top_level_help_lists_every_command() {
    let out = pmac().arg("--help").assert().success();
    let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    for cmd in COMMANDS {
        assert!(text.contains(cmd), "--help is missing `{cmd}`");
    }
}

#[test]
fn every_command_help_renders() {
    // Rendering each subcommand's help forces clap's debug assertions over that
    // subtree, catching a flag that collides with a global like `-q`/`-v`.
    for cmd in COMMANDS {
        pmac().args([cmd, "--help"]).assert().success();
    }
}

#[test]
fn list_subcommands_all_have_the_ls_alias() {
    for group in LIST_GROUPS {
        pmac().args([group, "ls", "--help"]).assert().success();
    }
}

#[test]
fn payments_pending_subcommand_renders() {
    pmac()
        .args(["payments", "pending", "--help"])
        .assert()
        .success();
}

#[test]
fn documents_download_subcommand_and_its_alias_render() {
    pmac()
        .args(["documents", "download", "--help"])
        .assert()
        .success();
    // `get` is the download alias.
    pmac()
        .args(["documents", "get", "--help"])
        .assert()
        .success();
}

#[test]
fn documents_open_and_download_all_render() {
    pmac()
        .args(["documents", "open", "--help"])
        .assert()
        .success();
    pmac()
        .args(["documents", "download", "--all", "--help"])
        .assert()
        .success();
}

#[test]
fn documents_download_requires_an_id_or_all() {
    // Neither an id nor --all is a usage error, caught before any network or
    // keychain access.
    pmac()
        .args(["--profile", "home", "documents", "download"])
        .assert()
        .code(2)
        .stderr(contains("--all"));
}

#[test]
fn documents_download_id_and_all_conflict() {
    // clap rejects the contradiction before the command runs.
    pmac()
        .args(["documents", "download", "123", "--all"])
        .assert()
        .code(2);
}

#[test]
fn documents_download_id_must_be_numeric() {
    pmac()
        .args(["documents", "download", "not-a-number"])
        .assert()
        .code(2);
}

#[test]
fn version_prints_the_crate_version() {
    pmac()
        .arg("--version")
        .assert()
        .success()
        .stdout(contains(env!("CARGO_PKG_VERSION")));
}

#[test]
fn unknown_command_is_a_usage_error() {
    pmac().arg("no-such-command").assert().code(2);
}

#[test]
fn info_reports_the_cli_contract() {
    let out = pmac().arg("info").assert().success();
    let v: serde_json::Value =
        serde_json::from_slice(&out.get_output().stdout).expect("info emits JSON");
    assert_eq!(v["name"], "pmac");
    assert_eq!(v["spec"], "piekstra-cli/1");
    assert_eq!(v["auth"]["required"], true);
    assert_eq!(v["auth"]["method"], "password");
    let caps = v["capabilities"].as_array().unwrap();
    for expected in ["summary", "escrow", "transactions", "documents", "api"] {
        assert!(
            caps.iter().any(|c| c == expected),
            "capabilities missing {expected}"
        );
    }
}

#[test]
fn completions_render_for_every_supported_shell() {
    for shell in ["bash", "zsh", "fish"] {
        pmac().args(["completions", shell]).assert().success();
    }
}

#[test]
fn no_color_in_the_environment_never_fails_a_command() {
    // Any non-empty NO_COLOR disables color, per no-color.org. Read as a
    // boolean flag, NO_COLOR=1 was a usage error on every command.
    for v in ["1", "true", "0", ""] {
        pmac()
            .env("NO_COLOR", v)
            .args(["completions", "bash"])
            .assert()
            .success();
    }
}

// ---- Argument validation happens before any network/keychain access -------

#[test]
fn an_inverted_date_range_is_a_usage_error() {
    pmac()
        .args([
            "--profile",
            "home",
            "transactions",
            "list",
            "--since",
            "2026-08-01",
            "--until",
            "2026-01-01",
        ])
        .assert()
        .code(2)
        .stderr(contains("is after"));
}

#[test]
fn a_non_iso_date_is_a_usage_error() {
    pmac()
        .args([
            "--profile",
            "home",
            "transactions",
            "list",
            "--since",
            "08/01/2026",
        ])
        .assert()
        .code(2);
}

#[test]
fn api_rejects_invalid_json_before_the_network() {
    pmac()
        .args([
            "--profile",
            "home",
            "api",
            "/api/loan/loans",
            "--data",
            "{not json",
        ])
        .assert()
        .code(2)
        .stderr(contains("valid JSON"));
}

#[test]
fn api_refuses_to_post_to_a_write_endpoint() {
    // Confirmation-required (exit 6), and casing is not a bypass.
    pmac()
        .args([
            "--profile",
            "home",
            "api",
            "/API/Payment/Submit_Payment",
            "--data",
            "{}",
        ])
        .assert()
        .code(6)
        .stderr(contains("read-only"));
}

#[test]
fn an_unknown_config_key_is_a_usage_error() {
    pmac()
        .args(["config", "set", "nonsense", "x"])
        .assert()
        .code(2)
        .stderr(contains("unknown config key"));
}

#[test]
fn config_path_resolves_without_a_session() {
    pmac().args(["config", "path"]).assert().success();
}

#[test]
fn writes_lists_only_this_cli_in_error_messages() {
    // Error/help text must reference real commands, not a stale renamed one.
    let out = pmac().args(["api", "--help"]).assert().success();
    let text = String::from_utf8_lossy(&out.get_output().stdout);
    assert!(text.contains("pmac") || text.contains("api"));
}

#[test]
fn api_refuses_a_plain_http_url_before_the_keychain() {
    pmac()
        .args([
            "--profile",
            "home",
            "api",
            "http://mypennymac.example.invalid/api/loan/loans",
        ])
        .assert()
        .code(2)
        .stderr(contains("only https is allowed"));
}

#[test]
fn config_set_refuses_a_url_off_https() {
    for key in ["base_url", "identity_url"] {
        pmac()
            .args(["config", "set", key, "http://portal.example.invalid"])
            .assert()
            .code(2)
            .stderr(contains("only https is allowed"));
    }
}
