//! The binary against a portal of the test's own on 127.0.0.1: what signs in, what is
//! sent, and above all what is not sent a second time. The keychain is files in a
//! temporary home, and every value is invented.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use assert_cmd::assert::Assert;
use assert_cmd::Command;
use serde_json::{json, Value};

/// What the portal does with the password.
#[derive(Clone, Copy, PartialEq)]
enum Answer {
    /// Signs in: the device is trusted.
    Session,
    Wrong,
    Locked,
    /// Wants a code, and offers where to send it.
    Code,
    /// A page that is none of the sign-in's.
    Nonsense,
    Busy,
}

#[derive(Default)]
struct Seen {
    /// Each password that was sent: the user name, the password as it is encoded, and
    /// whether the device trust came with it.
    passwords: Vec<(String, String, bool)>,
    codes_requested: usize,
    codes_entered: Vec<String>,
    /// Reads that were told their session has ended.
    refused_reads: usize,
    /// The password is answered once this many reads were refused.
    hold_until_refused: usize,
}

struct Portal {
    url: String,
    answer: Arc<Mutex<Answer>>,
    seen: Arc<Mutex<Seen>>,
}

impl Portal {
    fn start(answer: Answer) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let portal = Portal {
            url,
            answer: Arc::new(Mutex::new(answer)),
            seen: Arc::default(),
        };
        let (answer, seen) = (portal.answer.clone(), portal.seen.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let (answer, seen) = (*answer.lock().unwrap(), seen.clone());
                std::thread::spawn(move || serve(stream, answer, &seen));
            }
        });
        portal
    }

    fn answers(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    fn sent(&self) -> usize {
        self.seen.lock().unwrap().passwords.len()
    }

    fn codes(&self) -> usize {
        self.seen.lock().unwrap().codes_requested
    }
}

/// One request, for the identity provider and the portal alike. A session is the cookie
/// `PMST=live`, so a test ends it by storing another value.
fn serve(mut stream: TcpStream, answer: Answer, seen: &Mutex<Seen>) {
    let mut raw = Vec::new();
    let mut buffer = [0; 4096];
    let (head, body) = loop {
        let n = stream.read(&mut buffer).unwrap_or(0);
        raw.extend_from_slice(&buffer[..n]);
        let text = String::from_utf8_lossy(&raw).to_string();
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            if n == 0 {
                return;
            }
            continue;
        };
        let length = head
            .lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
            .map_or(0, |(_, v)| v.trim().parse().unwrap());
        if body.len() >= length || n == 0 {
            break (head.to_string(), body.to_string());
        }
    };
    let has = |cookie: &str| head.contains(cookie);
    let path = head.split(' ').nth(1).unwrap_or("").to_string();
    let path = path.split('?').next().unwrap();
    let mut status = "200 OK";
    let mut cookie = "";
    const SESSION: &str = "Set-Cookie: PMST=live; Path=/\r\n";
    const SIGN_IN: &str = r#"<meta name="csrf-token" content="dummy" /><input id="password">"#;
    let html = match path {
        "/oauth/authorize" if has("code=entered") => {
            cookie = SESSION;
            String::new()
        }
        "/oauth/authorize" => SIGN_IN.to_string(),
        "/users/validate" => {
            let form = reqwest::Url::parse(&format!("http://h/?{body}")).unwrap();
            let field = |name: &str| form.query_pairs().find(|(k, _)| k == name).unwrap().1;
            let (user, password) = (field("user[user_name]"), field("user[password]"));
            let trusted = has("x_tfa=trusted");
            let sent = (user.to_string(), password.to_string(), trusted);
            seen.lock().unwrap().passwords.push(sent);
            loop {
                let held = seen.lock().unwrap();
                if held.refused_reads >= held.hold_until_refused {
                    break;
                }
                drop(held);
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            match answer {
                Answer::Session => {
                    cookie = SESSION;
                    String::new()
                }
                Answer::Wrong => SIGN_IN.into(),
                Answer::Locked => format!("{SIGN_IN} Your account is locked."),
                Answer::Code => {
                    cookie = "Set-Cookie: identity=parked; Path=/\r\n";
                    r#"<button id="tfaSms">"#.into()
                }
                Answer::Nonsense => "maintenance".into(),
                Answer::Busy => {
                    status = "503 Service Unavailable";
                    String::new()
                }
            }
        }
        "/users/mfa/request_verification" => {
            assert!(has("identity=parked"));
            seen.lock().unwrap().codes_requested += 1;
            "{}".into()
        }
        "/users/mfa/verify" => {
            assert!(
                has("identity=parked"),
                "the sign-in that asked for the code"
            );
            let v: Value = serde_json::from_str(&body).unwrap();
            let code = v["verification_token"].as_str().unwrap().to_string();
            let right = code == "123456";
            seen.lock().unwrap().codes_entered.push(code);
            match right {
                true => {
                    cookie = "Set-Cookie: code=entered; Path=/\r\nSet-Cookie: x_tfa=new; Path=/\r\n"
                }
                false => status = "422 Unprocessable Entity",
            }
            "{}".into()
        }
        "/api/account/request_token" if has("PMST=live") => {
            // The load balancer's cookie changes with each answer.
            cookie = "Set-Cookie: AWSALB=rotated; Path=/\r\n";
            json!({"is_logged_in": true, "user_access": "dummy", "loan_numbers": 1}).to_string()
        }
        "/api/account/request_token" => {
            seen.lock().unwrap().refused_reads += 1;
            json!({"is_logged_in": false}).to_string()
        }
        _ => json!({"ok": true}).to_string(),
    };
    let _ = write!(
        stream,
        "HTTP/1.1 {status}\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
}

/// The password as the site's own script sends it.
fn encoded(password: &str) -> String {
    let codes: Vec<String> = password.bytes().map(|b| b.to_string()).collect();
    base64(codes.join(",").as_bytes())
}

fn base64(bytes: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let group = |c: &[u8]| {
        let n = c.iter().fold(0u32, |n, b| n << 8 | *b as u32) << (8 * (3 - c.len()));
        let digit = |i: usize| match i <= c.len() {
            true => ABC[(n >> (18 - 6 * i)) as usize & 63] as char,
            false => '=',
        };
        [digit(0), digit(1), digit(2), digit(3)]
    };
    bytes.chunks(3).flat_map(group).collect()
}

/// A home with `pmac` set up for `portal`.
struct Home {
    dir: tempfile::TempDir,
}

impl Home {
    /// As the release before profiles left it: a username in the config and its keychain
    /// items, whose session has ended and whose device is trusted.
    fn before_profiles(portal: &Portal) -> Self {
        let home = Home {
            dir: tempfile::tempdir().unwrap(),
        };
        let url = &portal.url;
        home.write(
            "config.json",
            &json!({"base_url": url, "identity_url": url, "username": "someone"}).to_string(),
        );
        home.write("test-keys/password", "dummy-one");
        home.write("test-keys/session", "PMST=ended");
        home.write("test-keys/device", "x_tfa=trusted");
        home
    }

    /// [`before_profiles`](Self::before_profiles), adopted as `home`.
    fn adopted(portal: &Portal) -> Self {
        let home = Self::before_profiles(portal);
        home.pmac(&["profiles", "adopt", "home"]).success();
        home
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.dir.path().join("pmac").join(rel)
    }

    fn write(&self, rel: &str, value: &str) {
        let path = self.path(rel);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, value).unwrap();
    }

    fn item(&self, account: &str) -> Option<String> {
        std::fs::read_to_string(self.path("test-keys").join(account)).ok()
    }

    fn config(&self) -> Value {
        serde_json::from_str(&std::fs::read_to_string(self.path("config.json")).unwrap()).unwrap()
    }

    fn pmac(&self, args: &[&str]) -> Assert {
        self.pmac_with(args, "")
    }

    fn pmac_with(&self, args: &[&str], stdin: &str) -> Assert {
        Command::cargo_bin("pmac")
            .unwrap()
            .env("HOME", self.dir.path())
            .env("XDG_CONFIG_HOME", self.dir.path())
            .env("PMAC_TEST_KEYS", "1")
            .env_remove("PMAC_USERNAME")
            .args(args)
            .write_stdin(stdin)
            .assert()
    }

    /// A read of the portal as profile `home`: the exit code and the error's reason.
    fn read_portal(&self) -> (i32, String) {
        let out = self.pmac(&["--profile", "home", "--json", "api", "/data"]);
        let out = out.get_output();
        let v: Value = serde_json::from_slice(&out.stdout).unwrap();
        let reason = v["error"]["reason"].as_str().unwrap_or("").to_string();
        (out.status.code().unwrap(), reason)
    }

    fn end_session(&self) {
        self.write("test-keys/session", "PMST=ended");
    }
}

fn text(assert: &Assert) -> String {
    let out = assert.get_output();
    String::from_utf8_lossy(&[out.stdout.clone(), out.stderr.clone()].concat()).to_string()
}

#[test]
fn a_command_without_a_profile_names_them_and_reads_nothing() {
    let portal = Portal::start(Answer::Session);
    let home = Home::before_profiles(&portal);
    let said = text(&home.pmac(&["summary"]).code(2));
    assert!(said.contains("profiles adopt"), "{said}");
    home.pmac(&["profiles", "adopt", "home"]).success();
    for args in [
        &["summary"][..],
        &["balance"],
        &["loan"],
        &["escrow"],
        &["autopay"],
        &["transactions", "list"],
        &["payments", "pending"],
        &["methods", "list"],
        &["documents", "list"],
        &["messages", "list"],
        &["profile"],
        &["api", "/data"],
        &["auth", "login"],
        &["auth", "status"],
        &["auth", "logout", "--forget"],
        &["auth", "retry", "--force"],
        &["auth", "key"],
        &["config", "set", "username", "another"],
    ] {
        let said = text(&home.pmac(args).code(2));
        assert!(
            said.contains("--profile") && said.contains("home"),
            "{args:?}: {said}"
        );
    }
    assert_eq!(portal.sent(), 0);
    for args in [&["profiles", "list"][..], &["info"], &["writes"]] {
        home.pmac(args).success();
    }
}

/// The upgrade and the way back: adopting moves none of the items, and what the release
/// before profiles reads is there, as it is now, after a new sign-in too.
#[test]
fn the_adopted_sign_in_stays_where_the_release_before_finds_it() {
    let portal = Portal::start(Answer::Session);
    let home = Home::before_profiles(&portal);
    let before = std::fs::read(home.path("config.json")).unwrap();
    home.pmac(&["profiles", "adopt", "home"]).success();
    assert_eq!(home.config()["username"], "someone");
    let copy = std::fs::read(home.path("config.json.before-storage-names")).unwrap();
    assert_eq!(copy, before);

    assert_eq!(home.read_portal().0, 0);
    let seen = portal.seen.lock().unwrap().passwords.clone();
    assert_eq!(seen, [("someone".to_string(), encoded("dummy-one"), true)]);
    assert_eq!(home.item("password").as_deref(), Some("dummy-one"));
    let session = home.item("session").unwrap();
    assert!(
        session.contains("PMST=live") && session.contains("AWSALB=rotated"),
        "{session}"
    );
    assert_eq!(home.item("device").as_deref(), Some("x_tfa=trusted"));
    assert_eq!(home.read_portal().0, 0);
    assert_eq!(portal.sent(), 1);
}

/// Each answer to the password, the reason a later command stops with, and how often the
/// password goes out in three commands. No read has a code sent to the phone.
#[test]
fn a_password_that_did_not_sign_in_is_not_sent_again_by_a_read() {
    for (answer, reason, sent) in [
        (Answer::Wrong, "password_refused", 1),
        (Answer::Locked, "account_locked", 1),
        (Answer::Code, "password_needs_person", 1),
        (Answer::Nonsense, "password_outcome_unknown", 1),
        // Not judged: the next command tries again.
        (Answer::Busy, "", 3),
    ] {
        let portal = Portal::start(answer);
        let home = Home::adopted(&portal);
        let codes: Vec<i32> = (0..3)
            .map(|_| {
                let (code, said) = home.read_portal();
                assert_eq!(said, reason);
                code
            })
            .collect();
        match answer {
            Answer::Busy => assert_eq!(codes, [5, 5, 5]),
            Answer::Nonsense => assert_eq!(codes, [5, 3, 3]),
            _ => assert_eq!(codes, [3, 3, 3], "{reason}"),
        }
        assert_eq!(portal.sent(), sent, "{reason}");
        assert_eq!(portal.codes(), 0, "{reason}");
        let status = home.pmac(&["--profile", "home", "--json", "auth", "status"]);
        let status: Value = serde_json::from_slice(&status.get_output().stdout).unwrap();
        let block = &status["password_block"];
        match answer {
            Answer::Busy => assert!(block.is_null(), "{block}"),
            _ => assert_eq!(block["reason"], reason),
        }
    }
}

/// With no device trust the portal would want a code, so a read sends nothing at all.
#[test]
fn a_read_without_device_trust_sends_nothing() {
    let portal = Portal::start(Answer::Code);
    let home = Home::adopted(&portal);
    std::fs::remove_file(home.path("test-keys/device")).unwrap();
    assert_eq!(home.read_portal(), (3, "password_needs_person".into()));
    assert_eq!(portal.sent(), 0);
}

/// `auth login` is what has the code sent, so it may send the password that a read was
/// told to bring a code for. Then that code is waiting, and nothing is sent.
#[test]
fn a_sign_in_asks_for_one_code_and_then_waits_for_it() {
    let portal = Portal::start(Answer::Code);
    let home = Home::adopted(&portal);
    let login = ["--profile", "home", "auth", "login"];
    let with = |more: &[&str]| home.pmac(&[&login[..], more].concat());
    assert_eq!(home.read_portal().1, "password_needs_person");

    // A program sends no password that is on record, and has no code sent.
    let said = text(&with(&["--non-interactive"]).code(3));
    assert!(said.contains("auth login --profile home"), "{said}");
    assert_eq!((portal.sent(), portal.codes()), (1, 0));

    let said = text(&with(&[]).code(3));
    assert!(said.contains("--code <CODE> --profile home"), "{said}");
    for more in [&[][..], &["--non-interactive"]] {
        let said = text(&with(more).code(3));
        assert!(
            said.contains("can still be entered") && said.contains("--new-code"),
            "{said}"
        );
    }
    assert_eq!(home.read_portal().1, "code_waiting");
    assert_eq!((portal.sent(), portal.codes()), (2, 1));
    with(&["--new-code"]).code(3);
    assert_eq!((portal.sent(), portal.codes()), (3, 2));

    with(&["--code", "123456"]).success();
    assert_eq!(home.read_portal().0, 0);
    assert_eq!(home.item("device").as_deref(), Some("x_tfa=new"));
    assert_eq!(home.item("pending-login"), None);
    with(&["--code", "123456"]).code(2);

    // The session ends: one read asks again, and the next one does not.
    home.end_session();
    assert_eq!(home.read_portal().1, "password_needs_person");
    assert_eq!(home.read_portal().1, "password_needs_person");
    assert_eq!((portal.sent(), portal.codes()), (4, 2));
}

/// A program's sign-in with no record sends the password once, and has no code sent.
#[test]
fn an_unattended_sign_in_never_has_a_code_sent() {
    let portal = Portal::start(Answer::Code);
    let home = Home::adopted(&portal);
    for _ in 0..2 {
        home.pmac(&["--profile", "home", "auth", "login", "--non-interactive"])
            .code(3);
    }
    assert_eq!((portal.sent(), portal.codes()), (1, 0));
}

/// A refused password waits for a person: another password, or one more try. The error
/// says the way out for a password the release before profiles stored meanwhile.
#[test]
fn a_refused_password_needs_a_new_one_or_a_retry() {
    let portal = Portal::start(Answer::Wrong);
    let home = Home::adopted(&portal);
    assert_eq!(home.read_portal().1, "password_refused");
    let said = text(&home.pmac(&["--profile", "home", "auth", "login"]).code(3));
    assert!(
        said.contains("auth login --overwrite --profile home"),
        "{said}"
    );
    assert!(
        said.contains("a release before 0.3.0 stored another password"),
        "{said}"
    );
    home.pmac(&["--profile", "home", "auth", "retry"]).code(6);
    assert_eq!(portal.sent(), 1);

    // As that release would.
    home.write("test-keys/password", "dummy-two");
    assert_eq!(home.read_portal().1, "password_refused");
    portal.answers(Answer::Session);
    let retry = ["--profile", "home", "--json", "auth", "retry", "--force"];
    let answer = |a: Assert| -> Value { serde_json::from_slice(&a.get_output().stdout).unwrap() };
    let v = answer(home.pmac(&retry).success());
    let expected = json!({"schema": "auth-retry/v1", "sent": true, "signed_in": true});
    assert_eq!(v, expected);
    let last = || {
        portal
            .seen
            .lock()
            .unwrap()
            .passwords
            .last()
            .cloned()
            .unwrap()
            .1
    };
    assert_eq!(last(), encoded("dummy-two"));
    let v = answer(home.pmac(&retry).success());
    assert_eq!((&v["sent"], &v["signed_in"]), (&json!(false), &json!(true)));

    // Another password starts without a record, and is the one that is sent.
    home.end_session();
    portal.answers(Answer::Wrong);
    assert_eq!(home.read_portal().1, "password_refused");
    portal.answers(Answer::Session);
    home.pmac_with(
        &[
            "--profile",
            "home",
            "auth",
            "login",
            "--overwrite",
            "--stdin",
        ],
        "dummy-three\n",
    )
    .success();
    assert_eq!(last(), encoded("dummy-three"));
    assert_eq!(home.item("password").as_deref(), Some("dummy-three"));
}

/// Two logins: each has its own username, password, session and record.
#[test]
fn profiles_keep_their_sign_ins_apart() {
    let portal = Portal::start(Answer::Session);
    let home = Home::adopted(&portal);
    home.pmac(&["profiles", "add", "work"]).success();
    let work = |args: &[&str], stdin: &str| {
        home.pmac_with(&[&["--profile", "work"][..], args].concat(), stdin)
    };
    let said = text(&work(&["auth", "login", "--stdin"], "dummy-two\n").code(2));
    assert!(said.contains("config set username"), "{said}");
    work(&["config", "set", "username", "another"], "").success();
    work(&["auth", "login", "--stdin"], "dummy-two\n").success();
    assert_eq!(
        portal.seen.lock().unwrap().passwords,
        [("another".to_string(), encoded("dummy-two"), false)]
    );
    work(&["api", "/data"], "").success();
    work(&["auth", "logout", "--forget"], "").success();
    work(&["api", "/data"], "").code(3);
    assert_eq!(home.item("password").as_deref(), Some("dummy-one"));
    assert_eq!(home.read_portal().0, 0);

    home.pmac(&["profiles", "remove", "home", "--force"])
        .success();
    for account in ["password", "session", "device", "pending-login"] {
        assert_eq!(home.item(account), None, "{account}");
    }
    assert!(home.config()["username"].is_null());
    assert!(home.config()["profiles"]["work"].is_object());
}

/// Another username than the stored password's: nothing goes out under the wrong name,
/// the earlier account's session is not read, and no code is entered for it. That holds
/// right after the adoption too, when the entry does not yet say whose it is.
#[test]
fn a_changed_username_stops_until_its_password_is_stored() {
    let portal = Portal::start(Answer::Code);
    let home = Home::adopted(&portal);
    let set = |name: &str| {
        home.pmac(&["--profile", "home", "config", "set", "username", name])
            .success();
    };
    set("another");
    // The release before profiles reads this password with this name.
    assert_eq!(home.config()["username"], "another");
    for verify in [&[][..], &["--verify"]] {
        let args = [
            &["--profile", "home", "--json", "auth", "status"][..],
            verify,
        ]
        .concat();
        let out = home.pmac(&args).code(if verify.is_empty() { 0 } else { 3 });
        let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
        assert_eq!(v["authenticated"], false);
        assert_eq!(v["mismatch"]["reason"], "account_mismatch");
    }
    assert_eq!(home.read_portal(), (3, "account_mismatch".into()));
    home.pmac(&["--profile", "home", "auth", "login"]).code(3);
    assert_eq!(portal.sent(), 0);

    // Taken away and set again, the entry still says whose it is.
    home.pmac(&["--profile", "home", "config", "unset", "username"])
        .success();
    set("another");
    assert_eq!(home.read_portal().1, "account_mismatch");

    set("someone");
    home.pmac(&["--profile", "home", "auth", "login"]).code(3);
    assert_eq!(portal.codes(), 1);
    set("another");
    home.pmac(&["--profile", "home", "auth", "login", "--code", "123456"])
        .code(3);
    assert!(portal.seen.lock().unwrap().codes_entered.is_empty());
}

/// `auth set-credential` stores a password with no record, and none over another without
/// `--overwrite`.
#[test]
fn a_password_set_by_hand_is_the_one_that_is_sent() {
    let portal = Portal::start(Answer::Wrong);
    let home = Home::adopted(&portal);
    assert_eq!(home.read_portal().1, "password_refused");
    let set = ["--profile", "home", "auth", "set-credential", "--stdin"];
    home.pmac_with(&set, "dummy-two\n").code(2);
    portal.answers(Answer::Session);
    assert_eq!(home.read_portal().1, "password_refused");
    home.pmac_with(&[&set[..], &["--overwrite"]].concat(), "dummy-two\n")
        .success();
    assert_eq!(home.read_portal().0, 0);
    let last = portal.seen.lock().unwrap().passwords.last().cloned();
    assert_eq!(last, Some(("someone".into(), encoded("dummy-two"), true)));
}

/// A code the portal does not take spends the parked login, and the next sign-in asks for
/// another.
#[test]
fn a_code_that_did_not_work_is_spent() {
    let portal = Portal::start(Answer::Code);
    let home = Home::adopted(&portal);
    let login = ["--profile", "home", "auth", "login"];
    let with = |more: &[&str]| home.pmac(&[&login[..], more].concat());
    with(&["--new-code", "--non-interactive"]).code(2);
    assert_eq!(portal.sent(), 0);
    with(&[]).code(3);
    let said = text(&with(&["--code", "000000"]).code(3));
    assert!(said.contains("auth login --profile home"), "{said}");
    with(&[]).code(3);
    assert_eq!(portal.codes(), 2);
    with(&["--code", "123456"]).success();
    assert_eq!(home.read_portal().0, 0);
}

#[test]
fn a_logout_keeps_the_password_and_the_device_trust() {
    let portal = Portal::start(Answer::Session);
    let home = Home::adopted(&portal);
    home.pmac(&["--profile", "home", "auth", "logout"])
        .success();
    assert_eq!(home.item("session"), None);
    assert!(home.item("password").is_some() && home.item("device").is_some());
    home.pmac(&["--profile", "home", "auth", "logout", "--forget"])
        .success();
    assert!(home.item("password").is_none() && home.item("device").is_none());
    home.pmac(&["profiles", "list"]).success();
    assert_eq!(portal.sent(), 0);
}

/// `auth key` reads every item the profile's commands can need, in one document.
#[test]
fn a_key_check_names_every_item() {
    let portal = Portal::start(Answer::Session);
    let home = Home::adopted(&portal);
    assert_eq!(home.read_portal().0, 0);
    let out = home
        .pmac(&["--profile", "home", "--json", "auth", "key"])
        .success();
    let v: Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(v["schema"], "auth-key/v1");
    let items = v["items"].as_array().unwrap();
    let named = items.iter().map(|i| i["account"].as_str().unwrap());
    let expected = [
        "vault-key",
        "session",
        "password",
        "device",
        "pending-login",
    ];
    assert!(named.eq(expected), "{v}");
    assert_eq!(items[1]["read"], true);
}

/// Two commands find the session ended at once: one signs in, and the other takes the
/// session it got. The portal holds its answer to the password until both reads were
/// refused, so they do overlap.
#[test]
fn two_commands_at_once_send_one_password() {
    let portal = Portal::start(Answer::Session);
    let home = Home::adopted(&portal);
    portal.seen.lock().unwrap().hold_until_refused = 2;
    std::thread::scope(|scope| {
        let reads = [0; 2].map(|_| scope.spawn(|| home.read_portal().0));
        assert_eq!(reads.map(|r| r.join().unwrap()), [0, 0]);
    });
    assert_eq!(portal.sent(), 1);
}

/// `auth reset` takes the sign-in from before profiles with the vault, so a refused
/// password does not outlive its record.
#[test]
fn a_reset_takes_the_adopted_sign_in_with_its_record() {
    let portal = Portal::start(Answer::Wrong);
    let home = Home::adopted(&portal);
    assert_eq!(home.read_portal().1, "password_refused");
    home.pmac(&["auth", "reset", "--force"]).success();
    for account in ["password", "session", "device"] {
        assert_eq!(home.item(account), None, "{account}");
    }
    home.read_portal();
    assert_eq!(portal.sent(), 1);
}
