//! `pmac writes` — the portal's mutating endpoints this read-only CLI
//! deliberately does not implement. Prints the [`crate::writes`] catalog.

use pk_cli_core::{output, CliError, CommonArgs};
use serde_json::{json, Value};

use super::table_view;
use crate::writes::CAPABILITIES;

pub fn run(common: &CommonArgs) -> Result<(), CliError> {
    let items: Vec<Value> = CAPABILITIES
        .iter()
        .map(|c| {
            json!({
                "method": c.method,
                "path": c.path,
                "category": c.category.as_str(),
                "description": c.description,
            })
        })
        .collect();

    output::emit(
        common.json,
        "write-capability-list",
        json!({ "items": items }),
        |v| {
            if !common.quiet {
                eprintln!(
                "pmac is read-only. These portal endpoints are catalogued but NOT implemented:\n"
            );
            }
            output::table(&table_view(
                &super::items(v, "items"),
                &["category", "method", "path", "description"],
            ));
        },
    );
    Ok(())
}
