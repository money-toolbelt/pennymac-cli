# Changelog

## v0.3.0 — 2026-12-13

**Breaking**

- **Every command that touches the account needs `--profile <NAME>`**; `info`, `writes`,
  `profiles`, `config` (but `username`), `completions`, `self-update` and `auth reset` do
  not. There is no default, also with one profile. Without it a command is exit 2, reason
  `profile_required`, and lists the names.
- **Run `pmac profiles adopt <NAME>` once**, then `pmac auth key --profile <NAME>` at the
  screen. See "Upgrading" in the README, the way back included.
- `$PMAC_USERNAME` is no longer read: `pmac config set username <you> --profile <NAME>`.
- `auth logout --forget` keeps the config file, which holds the profiles.
- `auth set-credential` needs the profile's `username` first, and ends the stored session.
- `auth reset` removes the keychain items from before profiles too: their record of the last
  try is in the vault it clears. Store the password again with `auth login --overwrite`.
- `pmac profile` is the account holder, not a login; `account-holder` is another name for it.

**The stored password**

- **A read sends it once, and not again after a try that did not sign in**, until a person
  acts. Up to now every read of an ended session sent it again, refused or not. The README
  lists each `error.reason`, and `auth status` has `password_block`.
- **`auth login --non-interactive` never has a code sent to your phone**, and never sends a
  password after a try that did not sign in. `auth login` sends nothing while an earlier
  code can still be entered; `--new-code` asks for another.
- `auth retry` sends the password once more after a confirmation.
- Two commands at once send one password. A changed `username` stops the command, so a
  password does not go out under another name.

**New**

- Several logins side by side: `pmac profiles add|list|rename|remove|leftovers`. Their
  sign-ins are in an encrypted vault under one keychain item.
- `auth key` reads every keychain item the profile's commands can need, so that each dialog
  of a new build is answered at once. `auth reset` removes every entry of the vault and its
  key.
- A keychain read without a terminal ends after 60 seconds with exit 3 (`key_not_read`)
  where it waited for ever. Do not run the command again at once, since each run raises
  another dialog. `PMAC_KEYCHAIN_WAIT` sets another wait in seconds, `0` for none.
- cli-common v0.57.0, up from v0.24.0.

## v0.2.3 and earlier

See the releases on GitHub.
