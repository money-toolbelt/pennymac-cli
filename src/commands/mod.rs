//! Domain command modules. Each read emits a `schema`-tagged DTO in `--json`
//! mode and a shaped table/kv view in text mode.

pub mod api;
pub mod autopay;
pub mod documents;
pub mod escrow;
pub mod loan;
pub mod messages;
pub mod methods;
pub mod payments;
pub mod profile;
pub mod summary;
pub mod transactions;
pub mod writes;

use pk_cli_core::{CliError, CommonArgs};
use serde_json::Value;

use crate::account::Account;
use crate::client::Portal;

// The output contract lives in the shared crate; re-exported so the command
// modules keep their short `use super::{emit, items, table_view}`.
pub use pk_cli_core::output::{rows_of as items, table_view};

/// Portal API paths the reads share. `loan_post` sends `{"loanId": <id>}`.
pub const LOANS: &str = "/api/loan/loans";
pub const LOAN_ACTIVITY: &str = "/api/loan/get_loan_activity";
pub const DOCUMENTS: &str = "/api/documents/get_docs";
pub const MESSAGES: &str = "/api/messages/get_messages";
pub const PAYMENT_INFO: &str = "/api/payment/get_payment_info";
pub const BANK_ACCOUNTS: &str = "/api/payment/get_bank_accounts";

pub struct Ctx<'a> {
    pub common: &'a CommonArgs,
    /// The account of the command's `--profile`.
    pub account: &'a Account<'a>,
}

impl Ctx<'_> {
    /// Run a read against the portal, signing in again once if the session has lapsed
    /// and the device is trusted ([`Account::read`]). **Reads only.**
    pub fn read<T>(&self, op: impl Fn(&Portal) -> Result<T, CliError>) -> Result<T, CliError> {
        self.account.read(op)
    }
}

/// Emit a DTO, taking the `--json` flag off the context.
pub fn emit(ctx: &Ctx, schema: &str, payload: Value, text: impl FnOnce(&Value)) {
    pk_cli_core::output::emit(ctx.common.json, schema, payload, text)
}

/// Print a "nothing here" line to stderr, so stdout stays a clean data stream.
pub fn note_empty(ctx: &Ctx, what: &str) {
    if !ctx.common.quiet {
        eprintln!("no {what} found");
    }
}

/// Apply the shared range flags to a list of DTO rows: keep those whose
/// `date_key` falls in the `--since`/`--until` window (inclusive; ISO dates
/// compare lexically), then cap at `--limit`. A row with no/absent date is not
/// filtered out by a bound, only by the limit.
pub fn paginate(rows: Vec<Value>, date_key: &str, range: &pk_cli_utility::RangeArgs) -> Vec<Value> {
    let keep = |row: &Value| {
        let date = row.get(date_key).and_then(Value::as_str);
        let after = range
            .since
            .as_deref()
            .zip(date)
            .map(|(s, d)| d >= s)
            .unwrap_or(true);
        let before = range
            .until
            .as_deref()
            .zip(date)
            .map(|(u, d)| d <= u)
            .unwrap_or(true);
        after && before
    };
    rows.into_iter()
        .filter(keep)
        .take(range.limit.map(|n| n as usize).unwrap_or(usize::MAX))
        .collect()
}

#[cfg(test)]
mod paginate_tests {
    use super::paginate;
    use pk_cli_utility::RangeArgs;
    use serde_json::json;

    fn rows() -> Vec<serde_json::Value> {
        vec![
            json!({ "date": "2026-08-05" }),
            json!({ "date": "2026-07-05" }),
            json!({ "date": "2026-06-05" }),
        ]
    }

    #[test]
    fn since_and_until_are_inclusive() {
        let r = RangeArgs {
            since: Some("2026-07-01".into()),
            until: Some("2026-08-05".into()),
            limit: None,
        };
        let out = paginate(rows(), "date", &r);
        assert_eq!(out.len(), 2);
        assert_eq!(out[0]["date"], json!("2026-08-05"));
    }

    #[test]
    fn limit_caps_after_filtering() {
        let r = RangeArgs {
            since: None,
            until: None,
            limit: Some(1),
        };
        assert_eq!(paginate(rows(), "date", &r).len(), 1);
    }

    #[test]
    fn no_flags_keeps_everything_and_a_custom_date_key_is_honored() {
        assert_eq!(paginate(rows(), "date", &RangeArgs::default()).len(), 3);
        let received = vec![json!({ "received": "2026-05-19" })];
        let r = RangeArgs {
            since: Some("2026-06-01".into()),
            until: None,
            limit: None,
        };
        assert!(paginate(received, "received", &r).is_empty());
    }
}
