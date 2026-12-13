# pennymac-cli (`pmac`)

Your [Pennymac](https://www.pennymac.com/) mortgage servicing portal
(`mypennymac.pennymac.com`) from the command line — balance, escrow, statements,
transactions, and documents, as JSON or tables, Keychain-secured.

**Read-only.** Every command observes; none pays, enrolls, or edits anything.
The portal's write surface is catalogued (`pmac writes`) but deliberately
unimplemented.

> ### ⚠️ Unofficial — read before you use it
>
> This is an independent, unofficial tool. It is **not affiliated with,
> authorized, endorsed by, or sponsored by PennyMac** or any of its entities;
> "PennyMac" and "Pennymac" are trademarks of their respective owners, used
> here only to describe what the tool talks to.
>
> It works by calling the same **undocumented** endpoints the portal's own web
> front end uses (see [`docs/api.md`](docs/api.md)), so a portal change can
> break it without notice. Automated access may be restricted by PennyMac's
> Terms of Service — **you are responsible for your own use** and for ensuring
> it complies with any agreement you have with them. It only ever logs in as
> **you**, with **your** credentials, to read **your own** account.
>
> Provided as-is, with no warranty, under the license below. Use at your own
> risk.

Conforms to the **piekstra-cli/1** spec: `--json` on every command, standard
`auth` / `config` / `self-update` / `completions` / `info`, secrets in the keychain or
in a vault whose key is in the keychain
secrets, ISO dates, and family exit codes.

## Install

```console
$ git clone https://github.com/money-toolbelt/pennymac-cli
$ cd pennymac-cli
$ make install      # cargo install + macOS re-sign so keychain grants persist
```

Requires a Rust toolchain. On macOS the binary is re-signed with a stable local
identity so the Keychain "Always Allow" grant survives reinstalls.

## Log in

Name a profile for the login. The username lives in config; the password in the
keychain or in a vault whose key is there. Pipe it straight from your password
manager — never type it on the command line:

```console
$ pmac profiles add home
$ pmac config set username <your-username> --profile home
$ op read 'op://Private/pennymac/password' | pmac auth set-credential --stdin --profile home
$ pmac auth login --profile home
```

**Every command that reads the account needs `--profile <NAME>`.** There is no
default, and no variable picks one, also when there is only one profile.
Without it a command is exit 2 and lists the names.

The first login on a machine needs a one-time SMS code (the portal's second
factor):

```console
$ pmac auth login --profile home
A verification code was sent to your phone/email on file.
Verification code: 123456
```

`--remember` is implied: the device is trusted afterward, so later logins — and
automatic re-auth when the session lapses — skip the code. On a headless box,
`pmac auth login` sends the code and exits 3; resume with
`pmac auth login --code <CODE> --profile home`. While that code can still be
entered (15 minutes), `auth login` sends nothing; `--new-code` asks for another.

### When the password is sent

A read whose session has ended sends the stored password once, under a lock, and
keeps what came of it. No read has a code sent to your phone. After a try that did
not sign in, later commands send nothing and are exit 3:

| `error.reason` | What to do |
| --- | --- |
| `password_needs_person` | the portal wants a code: `pmac auth login --profile <NAME>` |
| `code_waiting` | a code was sent: `pmac auth login --code <CODE> --profile <NAME>` |
| `password_refused` | store the current password: `pmac auth login --overwrite --profile <NAME>` |
| `account_locked` | unlock the account at the portal, then `pmac auth retry --profile <NAME>` |
| `password_outcome_unknown` | nobody knows whether the password was right. A command after 15 minutes sends it once more; after a second such try it waits for a person |
| `account_mismatch` | the profile's `username` was changed: store that username's password |

With `--json`, `auth status` has `password_block` (`reason`, `at`, `again_at`) while a try
holds the password back, and `mismatch` (the error) while the stored sign-in is of another
username. `auth retry` answers `auth-retry/v1`: `sent`, and `signed_in`; when the portal wants
a code it is exit 3, `code_waiting`, as for `auth login`.

`pmac auth retry --profile <NAME>` sends the password once more after you confirm it
(`--force` without a terminal). After a rate limit, a server error or no connection a
later command tries again, so this makes a locked account less likely and does not
rule it out. `pmac auth login --non-interactive` is for programs: it never has a code
sent, and never sends a password after a try that did not sign in.
`pmac config set auto_login false` stops every send by a read.

### Keychain dialogs

macOS asks once for each keychain item that a new build of `pmac` reads. After an
install or an update, at the screen, run

```console
$ pmac auth key --profile home
```

and answer each dialog with Always Allow. It asks for everything the profile's commands
can need, so that none is left for a run nobody watches:

| Profile | Items |
| --- | --- |
| adopted from a release before 0.3.0 | `vault-key`, `session`, `password`, `device`, and `pending-login` while a login waits for its code |
| any other | `vault-key` |

Without it an ordinary read asks for the session and the vault's key, and the first read
after the session ended for the password and the device trust as well. Without a terminal
a keychain read ends after 60 seconds with exit 3 (`key_not_read`; `PMAC_KEYCHAIN_WAIT`
sets another number). Do not run the command again at once: each run raises another
dialog.

### Upgrading from a release before 0.3.0

```console
$ pmac profiles adopt home     # once: the sign-in and the username you have become `home`
$ pmac auth key --profile home # at the screen: answer each dialog with Always Allow
```

Then pass `--profile home` everywhere. The sign-in stays in its four keychain items and
the username where it was in `config.json`. `$PMAC_USERNAME` is no longer read.

**Going back**: install the earlier release. It finds the password, the newest session
and the device trust. Put `~/.config/pmac/config.json.before-storage-names`, the config
as it was before the first `profiles` command, in the place of `config.json`, since the
earlier release drops the profiles when it writes the config. Keep a copy of the current
one first, and put that back when you upgrade again. Check `username` in the file you put
in place: it has to be the one the stored password belongs to. If the earlier release
stored another password while this one had recorded that the old one was refused, commands
stay stopped after the next upgrade until `pmac auth retry --profile <NAME>`, which sends
the stored one, or a new `pmac auth login --overwrite --profile <NAME>`.

## Use

```console
$ pmac summary --profile home  # amount due, due date, balances, rate, property
$ pmac balance --profile home  # same view, balance-first
$ pmac loan --profile home  # deep view: servicer, investor, rate type, terms, property, MI
$ pmac escrow --profile home  # escrow balance, monthly components, tax disbursements
$ pmac autopay --profile home  # ACH status, next draft, funding account
$ pmac transactions list --limit 10 --profile home
$ pmac payments list --since 2026-01-01 --profile home
$ pmac payments pending --profile home  # scheduled / in-flight drafts not yet posted
$ pmac methods list --profile home  # saved bank accounts (holder, routing, masked account)
$ pmac documents list --profile home  # statements, escrow analyses, 1098s (alias: statements)
$ pmac documents download <id> --profile home  # save that statement/1098 as a PDF (-o path, or - for stdout)
$ pmac documents download --all --since 2026-01-01 -o ./statements --profile home  # archive many at once
$ pmac documents open <id> --profile home  # download it and open in your PDF viewer
$ pmac messages list --profile home
$ pmac profile --profile home  # the account holder on file
$ pmac summary --json --profile home | jq .amount_due
```

Every command takes `--json` for a schema-tagged DTO on stdout (diagnostics go
to stderr, so pipes stay clean). Lists take `--limit N`, `--since`, and
`--until` (ISO `YYYY-MM-DD`), and each `list` has an `ls` alias.

### Raw API passthrough

```console
$ pmac api /api/session/check_authen_cookie --profile home
$ pmac api /api/loan/loans --loan --profile home   # inject {"loanId": <your loan>}
```

`api` attaches your session and bearer token automatically, and **refuses to
POST to any endpoint in the write catalog** (`pmac writes`) — the escape hatch
can't move money.

## Read-only, and how that's enforced

`pmac` implements no mutating endpoint. The portal's writes — one-time
payments, autopay, saved bank accounts, escrow-shortage elections, profile
edits — are listed by `pmac writes` and blocked by the `api` guard. See
[`docs/api.md`](docs/api.md) for the full map and [`SECURITY.md`](SECURITY.md)
for the threat model.

## Commands

| Command | What it shows |
| --- | --- |
| `profiles list \| add \| rename \| remove \| adopt \| leftovers` | one profile for each portal login |
| `auth login \| status \| logout \| set-credential` | credential + session management |
| `auth retry` | one more try of a stored password that commands stopped sending |
| `auth key`, `auth reset` | what the keychain does with each item; after a lost key, remove every entry of the vault and the keychain items from before profiles |
| `config path \| show \| set \| unset` | non-secret settings; `username` is the profile's, the rest is shared |
| `summary` / `balance` | amount due, due date, balances, rate, property |
| `loan` | deep loan view: servicer, investor, rate type, terms, property, MI |
| `escrow` | escrow balance, monthly components, tax/insurance disbursements |
| `autopay` | automatic-payment (ACH) status, next draft, funding account |
| `transactions list` | the full loan ledger |
| `payments list` / `payments pending` | posted payments / scheduled drafts |
| `methods list` | saved payment methods (holder, routing, masked account) |
| `documents list` (`statements`) | statements, escrow analyses, tax forms |
| `documents download` (`get`) | save one document, or `--all` to archive many, as PDFs |
| `documents open` | download a document and open it in the system viewer |
| `messages list` | message-center notices |
| `profile` | the account holder on file |
| `writes` | the mutating endpoints this CLI won't call |
| `api` | raw read-only passthrough |
| `self-update`, `completions`, `info` | family standard commands |

## Exit codes

`0` ok · `1` other · `2` usage, a missing `--profile` included · `3` auth
required/expired, or a keychain dialog was not answered · `4` not found · `5`
upstream (portal error), or another command held the sign-in's lock · `6`
confirmation required. With `--json`, `error.reason` tells causes apart: `3` with
`key_not_read` is no lapsed login.

## Development

```console
$ make verify      # fmt-check + clippy -D warnings + tests + smoke (the CI gate)
$ make test        # offline: no network but 127.0.0.1, no keychain
$ make dev         # debug build, re-signed
```

Tests are fully offline; portal data lives as scrubbed fixtures under
`tests/fixtures/`. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`AGENTS.md`](AGENTS.md).

## License

Copyright (C) 2026 Caleb Piekstra. Licensed under the GNU Affero General Public
License, version 3 only (AGPL-3.0-only); see [LICENSE](LICENSE). Releases up to
and including v0.2.3 were published under MIT OR Apache-2.0.
