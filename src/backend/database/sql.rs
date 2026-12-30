//! The one place that vouches for the statements this crate composes.
//!
//! sqlx 0.9 only accepts a `&'static str` as SQL unless the caller says, in
//! code, that it audited the string (`SqlSafeStr` / `AssertSqlSafe`). That is
//! a good rule: it makes "where does this statement's text come from?" a
//! question the compiler asks. This crate cannot satisfy it with literals,
//! because every table name carries the tenant id -- `t{id}_users`, from the
//! per-tenant table design in `CLAUDE.md` -- so the statement text is always
//! built at run time.
//!
//! What makes that safe is what the interpolated parts *are*:
//!
//!   * table and index names, from a `tenant_id: u32` (configured, or allocated by token routing) out of the resolved
//!     tenant configuration -- an integer, so it cannot carry SQL;
//!   * fixed keywords and placeholder indices this crate writes itself; and
//!   * attribute paths from `sortBy` and `filter`, which
//!     [`crate::backend::database::attr_path`] checks against RFC 7643
//!     Section 2.1's attribute-name grammar before they get here.
//!
//! Every client-supplied *value* is bound, never interpolated.
//!
//! Wrapping at one named function rather than writing `AssertSqlSafe` at each
//! of the ninety call sites keeps that reasoning in one reviewable place, and
//! makes `audited(` the grep that finds every statement covered by it.

use sqlx::AssertSqlSafe;

/// Marks SQL this crate composed itself -- see the module docs for the
/// audit this stands for. Never call it on a string that contains a value
/// from a request; bind that instead.
#[inline]
pub fn audited(sql: &str) -> AssertSqlSafe<&str> {
    AssertSqlSafe(sql)
}
