# Security Policy

## Reporting a vulnerability

Please report security issues privately via GitHub's
[security advisories](https://github.com/money-toolbelt/pennymac-cli/security/advisories/new)
rather than a public issue.

## Threat model

`pmac` authenticates to Pennymac's mortgage servicing portal on behalf of one
borrower and reads their loan and financial data. What's worth protecting:

- **The portal password.** Read at point of use, never logged, never on argv, never
  in a plain file. It is posted to the identity server in the site's own
  `base64(charCode,…)` encoding — an encoding, not encryption; treat the stored
  value as the password itself.
- **The session cookie** (`PMST`) and the **device-trust cookies**. Both are
  credentials: the session cookie reads the account until the portal expires it, and
  the device cookies let a login skip the SMS second factor. They are redacted from all
  output.

  All three are one entry per profile in an owner-only file under `~/.config/pmac/vault/`,
  encrypted with the key in the keychain item `piekstra.pmac` / `vault-key`. The profile
  that adopted the sign-in of a release before 0.3.0 keeps them in the keychain items they
  were in: `password`, `session`, `device` and, for a login that waits for its code,
  `pending-login`.
- **The portal username** is in `~/.config/pmac/config.json`, and in the copy
  `config.json.before-storage-names` beside it, made by the first `profiles` command.
- **The `user_access` bearer token.** Minted per session from
  `request_token`; held in memory only, never persisted, never logged.

## What this tool does not do

- It never mutates the portal — no payments, autopay changes, saved bank
  accounts, or profile edits. The write surface is catalogued in
  `src/writes.rs` and the `api` passthrough refuses to POST to any of it.
- It talks only to the configured portal host (`mypennymac.pennymac.com`) and
  its identity provider (`identity.pennymac.com`). No telemetry, no third
  parties.
- It hardcodes no secrets. The only non-secret constant is the portal's public
  OAuth `client_id`. `gitleaks` runs in CI over the full history.

## Handling credentials safely

Prefer piping from a password manager over typing:

```console
$ op read 'op://Private/pennymac/password' \
    | pmac auth set-credential --stdin --overwrite --profile <NAME>
```

`pmac auth logout --forget --profile <NAME>` removes the password, session cookie, and
device-trust cookies of that profile. `pmac profiles remove <NAME>` removes the profile
with them.
