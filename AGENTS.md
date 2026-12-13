# AGENTS.md — pennymac-cli

The canonical guide for working in this repo. `pmac` is a piekstra-family CLI
(spec **piekstra-cli/1**) over Pennymac's mortgage servicing portal. Rust, clap,
keychain-secured, self-updating. **Read-only.**

## Layout

| Path | What it owns |
| --- | --- |
| `src/main.rs` | clap tree, `--profile`, `config`/`self-update`/`completions`/`info`, exit-code mapping |
| `src/auth.rs` | `auth login`, `status`, `retry`, `logout`, `set-credential` |
| `src/account.rs` | one profile's account for one command: its sign-in, the one place that sends a password, signing in again for a read |
| `src/credentials.rs` | what a sign-in is, and the `Store` that keeps it: the four keychain items from before profiles, or the vault |
| `src/profiles.rs` | what `pmac profiles` needs to know of this CLI |
| `src/client.rs` | the `Portal`: OAuth login + MFA, `request_token` bearer, data calls, expiry detection |
| `src/config.rs` | non-secret settings |
| `src/dates.rs` | portal `…T00:00:00` → ISO `YYYY-MM-DD` |
| `src/parse.rs` | pure JSON → DTO mappers (the tested core) |
| `src/writes.rs` | catalog of mutating endpoints (never called) |
| `src/commands/*.rs` | one module per command group |
| `tests/` | offline black-box + fixture-contract tests |
| `docs/api.md` | the reverse-engineered endpoints **and the traps** |

Built on the shared `pk-cli-*` crates from
[`cli-common`](https://github.com/piekstra/cli-common), pinned to a tag. Reuse
those (`output`, `dates`, `Money`, `CredentialStore`, `AuthStatus`,
`RangeArgs`, `reauth`) before writing a helper.

## The auth model (the part that surprises people)

Two hosts, OAuth between them; reads use a cookie **and** a bearer. The full
map is in [`docs/api.md`](docs/api.md); the load-bearing facts:

- The login password is posted **base64(charCode,…)-encoded**, not raw — the
  site's own JS transform, reproduced in `client.rs::encode_password`. Raw
  fails with a `200`.
- First login needs an SMS code; `remember_me` then stores device-trust cookies
  (`device`) that make later logins skip MFA. Automatic
  re-auth only works when those are present.
- Every read exchanges the `PMST` cookie for a fresh `user_access` bearer via
  `GET /api/account/request_token`, then sends `Authorization: Bearer …` on the
  data endpoints.
- Session expiry is never a `401`: it's `is_logged_in:false`, a redirect to the
  identity host, or HTML where JSON was due. All three map to exit 3.

## Profiles, and where a sign-in is kept

Every command that touches an account takes `--profile <NAME>` (cli-common DESIGN.md
§2.5): no default, no variable, no lone profile picked. `as_profile` in `src/main.rs`
requires it first, before the keychain.

- **The profile that adopted the sign-in from before profiles keeps its four keychain
  items** (`password`, `session`, `device`, `pending-login`). Each change goes to the item
  it is of, so the release before profiles finds all of it as it is now. `legacy_credential`
  is `password`, which stands for all four. Whose the sign-in is, when a code was sent and
  what came of the last try of the password are in the profile's vault entry. Every other
  profile has one vault entry.
- **An ordinary read asks for the `session` item alone** (`Need::Session`), beside the
  vault. `auth key` reads every item a later run can need.
- **Every send of a password goes through `Account::send`**: under the refresh lock, with
  the sign-in read again, through `password_guard::send_password`. `Portal::login` says
  with `Unsigned` what an answer says of the password.
- **No read has a code sent.** `auth login` does, also when an earlier read ended in "needs
  a person", since that is what it is for; while a code can still be entered it sends
  nothing without `--new-code`. With `--non-interactive` it has no code sent and sends no
  password that has a record.
- **A password goes out under its own username only.** Until a sign-in from before profiles
  says whose it is, the top-level `username` is its owner, and `config set username` writes
  that beside it before it changes the name.
- **Messages name the profile.** The client does not know it and writes `<NAME>`, which
  `account::named` fills in at the end.

## Non-negotiable conventions

- **`--json` on every command**, one `schema`-tagged DTO on stdout; diagnostics
  to stderr. Exactly one JSON document per invocation.
- **Exit codes:** 0 ok · 2 usage · 3 auth · 4 not found · 5 upstream · 6
  confirmation required.
- **Validate args before touching keychain or network** — `--help` and bad
  input must never prompt, hang, or hit the portal.
- **Secrets are kept** in the keychain (`piekstra.pmac`), or in the vault encrypted
  under a key held there. They come in by prompt, stdin or `--from-env` — never argv,
  never a plain file, never a log. Full account numbers and tokens
  never appear in `--verbose`.
- **ISO `YYYY-MM-DD`** on every date flag; the portal's `…T00:00:00` stays
  internal.
- **Money is a string decimal** (`{"amount":"…","currency":"USD"}`), never a
  float — even though the portal sends bare floats.

## Read-only is enforced in three places

`src/writes.rs` (the catalog), the `api` POST guard, and the claims in
`README.md`/this file. They must stay in agreement — changing one means changing
all three. The catalog was built by reading the portal's front-end code
**without invoking anything**; these endpoints move real money out of a real
mortgage. Don't call one "to check the shape."

## Tests are offline, always

`make test`, no network but 127.0.0.1, no keychain. It builds with the feature
`test-keys`, in which `PMAC_TEST_KEYS` puts the keychain into files under a test's own
home; a plain `cargo test` leaves the two tests that run the binary out, and `make smoke`
checks that a build without the feature has no such code.

- `tests/sign_in.rs` — the binary against a portal of its own: what signs in, and how
  many passwords and codes arrive.

- `tests/cli_surface.rs` — black-box `assert_cmd`: every command's `--help`
  renders, exit codes, the write-guard, range validation, `info`, completions.
- `tests/fixture_shapes.rs` — the `parse::*` mappers over scrubbed captures in
  `tests/fixtures/`, so a portal field rename fails loudly; plus the positive
  scrub-enforcement test.
- Unit tests inline per module.

**Fixtures are scrubbed captures** — structure preserved exactly, every
identifying or financial value replaced with an obvious dummy. See
`tests/fixtures/README.md`; a test enforces it. Never commit a raw capture: a
`user_access` token or session cookie is a live credential.

## Dogfood before declaring done

`make verify` is necessary, not sufficient. Install and drive the real binary
across the surface — every command, `--json`, the error paths — since that is
what finds clap panics, provider quirks, and lying success messages.
**Reinstall after every fix** (`make install`): a stale `~/.cargo/bin/pmac`
serves old behavior. Testing against the live portal can cost an SMS code, so
keep the suite offline and don't burn codes casually.

## Definition of done

`make verify` green, CI green, the change dogfooded through the **installed**
binary, `--json` and human output in sync, `docs/api.md` matching reality, and
no secrets or personal data anywhere in the diff — fixtures included.
