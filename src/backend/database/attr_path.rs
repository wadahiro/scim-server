//! Validation for the SCIM attribute names that reach SQL as *text*.
//!
//! Most client-supplied data is bound as a query parameter and can therefore
//! contain anything. Two things cannot be bound, because SQL has no parameter
//! slot for them:
//!
//!   * the JSON path inside an `ORDER BY` expression, built from `sortBy`
//!     (RFC 7644 §3.4.3), and
//!   * the JSON path on the left of a filter comparison, built from the
//!     attribute name in a `filter` expression (§3.4.2.2).
//!
//! Both are interpolated into the statement text, so the only safe input is
//! one that *cannot* express SQL syntax. Escaping is deliberately not used
//! here: an escaping rule has to be correct for every backend's quoting and
//! JSON-path dialect, while a grammar check is the same for all of them and
//! fails closed.
//!
//! The grammar is the one RFC 7643 §2.1 defines for attribute names --
//! `ATTRNAME = ALPHA *(nameChar)`, `nameChar = "-" / "_" / DIGIT / ALPHA` --
//! applied to each `.`-separated segment of the path, plus the `$ref`
//! the core schemas themselves define (`src/schema/definitions.rs`), which
//! that production would otherwise reject.

use crate::error::{AppError, AppResult};
use crate::parser::filter_operator::FilterOperator;

/// `true` for one path segment that matches RFC 7643 §2.1's `ATTRNAME`, or
/// is the `$ref` the core schemas define.
fn segment_is_valid(segment: &str) -> bool {
    if segment == "$ref" {
        return true;
    }
    let mut chars = segment.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic() && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

/// Checks every `.`-separated segment of `path`.
///
/// `what` names the parameter the path came from, so the rejection message
/// tells the client which query parameter to fix.
fn validate(path: &str, what: &str) -> AppResult<()> {
    if path.is_empty() || !path.split('.').all(segment_is_valid) {
        return Err(AppError::BadRequest(format!(
            "{what} must be an attribute name in the notation of RFC 7644 \
             Section 3.10: each dot-separated part begins with a letter and \
             continues with letters, digits, '-' or '_'"
        )));
    }
    Ok(())
}

/// Validates a `sortBy` attribute path before it is interpolated into an
/// `ORDER BY` expression. Rejection surfaces as HTTP 400 with
/// `scimType: "invalidValue"`.
pub fn validate_sort_attribute(path: &str) -> AppResult<()> {
    validate(path, "sortBy")
}

/// Validates a filter attribute path before it is interpolated into a
/// comparison's left-hand side. Rejection surfaces as HTTP 400 with
/// `scimType: "invalidValue"`.
pub fn validate_filter_attribute(path: &str) -> AppResult<()> {
    validate(path, "the attribute name in `filter`")
}

/// Validates every attribute name a parsed filter mentions, including the
/// ones inside `Complex` (`attr[subfilter]`) and under the logical
/// operators.
///
/// Called at the single entry point of each backend's SQL generation
/// (`FilterConverter::to_where_clause`) rather than in each `handle_*`
/// helper: there are ten comparison helpers per backend and every one of
/// them interpolates the path, so checking at the entry is what makes
/// "no unchecked name reaches SQL" true by construction. The `match` is
/// exhaustive on purpose -- a new `FilterOperator` variant must not be able
/// to slip a name past this.
pub fn validate_filter_attributes(filter: &FilterOperator) -> AppResult<()> {
    match filter {
        FilterOperator::Equal(attr, _)
        | FilterOperator::NotEqual(attr, _)
        | FilterOperator::Contains(attr, _)
        | FilterOperator::StartsWith(attr, _)
        | FilterOperator::EndsWith(attr, _)
        | FilterOperator::GreaterThan(attr, _)
        | FilterOperator::GreaterThanOrEqual(attr, _)
        | FilterOperator::LessThan(attr, _)
        | FilterOperator::LessThanOrEqual(attr, _)
        | FilterOperator::Present(attr) => validate_filter_attribute(attr),
        FilterOperator::And(left, right) | FilterOperator::Or(left, right) => {
            validate_filter_attributes(left)?;
            validate_filter_attributes(right)
        }
        FilterOperator::Not(inner) => validate_filter_attributes(inner),
        FilterOperator::Complex(attr, inner) => {
            validate_filter_attribute(attr)?;
            validate_filter_attributes(inner)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_the_names_the_schemas_actually_use() {
        for ok in [
            "userName",
            "displayName",
            "name.givenName",
            "emails.value",
            "members.$ref",
            "x509Certificates",
            "urn-ish_name1",
            // `-` is a `nameChar`, so this is a legal attribute name. It is also
            // harmless: `--` can only begin a comment *outside* a string
            // literal, and leaving the literal needs a quote, which the
            // grammar rejects. Accepting it keeps the check to the grammar
            // instead of a blocklist of SQL-looking substrings.
            "has--comment",
        ] {
            assert!(
                validate_sort_attribute(ok).is_ok(),
                "{ok} should be accepted"
            );
        }
    }

    /// Every rejected case here is a character that would otherwise end up
    /// verbatim in the statement text. The assertion is on the grammar, not
    /// on any particular payload: a segment that is not `ALPHA *(nameChar)`
    /// never reaches SQL.
    #[test]
    fn rejects_anything_that_is_not_an_attribute_name() {
        for bad in [
            "",
            ".",
            "1leading",
            "has space",
            "has'quote",
            "has\"quote",
            "has(paren",
            "has)paren",
            "has,comma",
            "has;semicolon",
            "has/*comment",
            "name..empty",
            "$notref",
        ] {
            assert!(
                validate_sort_attribute(bad).is_err(),
                "{bad:?} should be rejected"
            );
            assert!(
                validate_filter_attribute(bad).is_err(),
                "{bad:?} should be rejected"
            );
        }
    }

    #[test]
    fn the_walker_reaches_names_nested_under_every_variant() {
        use serde_json::json;
        let bad = || FilterOperator::Equal("bad'".to_string(), json!("x"));
        let ok = || FilterOperator::Equal("userName".to_string(), json!("x"));

        assert!(validate_filter_attributes(&ok()).is_ok());
        assert!(validate_filter_attributes(&bad()).is_err());
        assert!(validate_filter_attributes(&FilterOperator::Not(Box::new(bad()))).is_err());
        assert!(
            validate_filter_attributes(&FilterOperator::And(Box::new(ok()), Box::new(bad())))
                .is_err(),
            "a bad name on the right of AND must still be caught"
        );
        assert!(
            validate_filter_attributes(&FilterOperator::Or(Box::new(bad()), Box::new(ok())))
                .is_err()
        );
        assert!(
            validate_filter_attributes(&FilterOperator::Complex(
                "emails".to_string(),
                Box::new(bad())
            ))
            .is_err(),
            "the sub-filter inside attr[...] must be checked too"
        );
        assert!(
            validate_filter_attributes(&FilterOperator::Complex(
                "bad'".to_string(),
                Box::new(ok())
            ))
            .is_err(),
            "the container name of attr[...] must be checked too"
        );
        assert!(validate_filter_attributes(&FilterOperator::Present("bad'".to_string())).is_err());
    }

    #[test]
    fn the_message_names_the_parameter_at_fault() {
        let sort = validate_sort_attribute("bad'").unwrap_err().to_string();
        assert!(sort.contains("sortBy"), "{sort}");
        let filter = validate_filter_attribute("bad'").unwrap_err().to_string();
        assert!(filter.contains("filter"), "{filter}");
    }
}
