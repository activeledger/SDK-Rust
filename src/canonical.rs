//! Canonical JSON: the exact bytes Activeledger signs.
//!
//! Signatures cover the bytes of `JSON.stringify($tx)` encoded as UTF-8 --
//! no hash prefix, no length prefix, no domain separator and **no key
//! sorting** beyond JavaScript's own: keys that are array indices (`"0"` to
//! `"4294967294"`) come first in ascending numeric order, then the rest in
//! insertion order. A signature over bytes that differ by a single escape is
//! invalid, and the ledger reports that as 1220 "Signature Incorrect",
//! which says nothing at all about serialisation.
//!
//! `serde_json` cannot produce these bytes. Its map is a `BTreeMap` that
//! sorts keys unless the crate-wide `preserve_order` feature is on -- and
//! turning that on from a library would silently change `serde_json`'s
//! behaviour for everything else in the consumer's binary. It also writes
//! `1.0` where JavaScript writes `1`. So this module owns the format.

use std::collections::HashMap;
use std::fmt::Write as _;

/// A JSON value that can be serialised canonically.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Bool(bool),
    /// An integer. Refused when serialised unless a JavaScript number, which
    /// is an f64, holds it exactly or prints with the same digits; send any
    /// other integer as a string.
    Integer(i64),
    Number(f64),
    String(String),
    Array(Vec<Value>),
    Object(Object),
}

/// A JSON object that preserves insertion order.
///
/// It is written the way JavaScript writes an object: array-index keys first
/// in ascending numeric order, then the other keys in insertion order.
/// [`Object::keys`] still returns insertion order.
///
/// Order is not a stylistic choice here. The ledger re-stringifies the
/// signed object; JavaScript order applies: integer-like keys first
/// ascending, then insertion order.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Object {
    keys: Vec<String>,
    values: HashMap<String, Value>,
}

impl Object {
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds or replaces a key. A replaced key keeps its original position.
    pub fn set(mut self, key: impl Into<String>, value: impl Into<Value>) -> Self {
        self.insert(key, value);
        self
    }

    /// The same as [`Object::set`], for when chaining does not suit.
    pub fn insert(&mut self, key: impl Into<String>, value: impl Into<Value>) {
        let key = key.into();
        if !self.values.contains_key(&key) {
            self.keys.push(key.clone());
        }
        self.values.insert(key, value.into());
    }

    pub fn get(&self, key: &str) -> Option<&Value> {
        self.values.get(key)
    }

    pub fn contains_key(&self, key: &str) -> bool {
        self.values.contains_key(key)
    }

    /// Keys in insertion order.
    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Entries in the order `JSON.stringify` writes them: keys that are
    /// array indices first, in ascending numeric order, then every other key
    /// in insertion order (ECMA-262 OrdinaryOwnPropertyKeys). The ledger
    /// re-stringifies the `$tx` it parsed, so `{"b":1,"2":2}` has to be
    /// signed as `{"2":2,"b":1}` or it is refused as 1220.
    fn entries(&self) -> impl Iterator<Item = (&String, &Value)> {
        let mut indices: Vec<(u32, &String)> = self
            .keys
            .iter()
            .filter_map(|k| array_index(k).map(|n| (n, k)))
            .collect();
        indices.sort_unstable_by_key(|(n, _)| *n);
        let others = self.keys.iter().filter(|k| array_index(k).is_none());
        indices
            .into_iter()
            .map(|(_, k)| k)
            .chain(others)
            .map(move |k| (k, &self.values[k]))
    }
}

/// The value of a key JavaScript treats as an array index: canonical decimal
/// digits (no sign, no leading zero) of at most 2^32 - 2.
fn array_index(key: &str) -> Option<u32> {
    let bytes = key.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 10
        || (bytes.len() > 1 && bytes[0] == b'0')
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let n: u64 = key.parse().ok()?;
    if n <= 4_294_967_294 {
        Some(n as u32)
    } else {
        None
    }
}

impl From<&str> for Value {
    fn from(v: &str) -> Self {
        Value::String(v.to_owned())
    }
}
impl From<String> for Value {
    fn from(v: String) -> Self {
        Value::String(v)
    }
}
impl From<i64> for Value {
    fn from(v: i64) -> Self {
        Value::Integer(v)
    }
}
impl From<i32> for Value {
    fn from(v: i32) -> Self {
        Value::Integer(v as i64)
    }
}
impl From<u32> for Value {
    fn from(v: u32) -> Self {
        Value::Integer(v as i64)
    }
}
impl From<f64> for Value {
    fn from(v: f64) -> Self {
        Value::Number(v)
    }
}
impl From<bool> for Value {
    fn from(v: bool) -> Self {
        Value::Bool(v)
    }
}
impl From<Object> for Value {
    fn from(v: Object) -> Self {
        Value::Object(v)
    }
}
impl<T: Into<Value>> From<Vec<T>> for Value {
    fn from(v: Vec<T>) -> Self {
        Value::Array(v.into_iter().map(Into::into).collect())
    }
}
impl<T: Into<Value>> From<Option<T>> for Value {
    fn from(v: Option<T>) -> Self {
        match v {
            Some(inner) => inner.into(),
            None => Value::Null,
        }
    }
}

/// A value that cannot be represented in the bytes the ledger signs.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum CanonicalError {
    /// `JSON.stringify` turns these into `null`, which would sign bytes the
    /// caller never intended. Refused instead.
    #[error("{0} cannot be signed")]
    NotFinite(&'static str),
    /// JavaScript has no integer type, so the ledger would store a different
    /// value.
    #[error(
        "{0} cannot be represented exactly as a JavaScript number - the ledger would store a \
         different value. Send it as a string."
    )]
    InexactInteger(i64),
}

/// Serialises to the exact string the ledger expects.
pub fn to_string(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(&mut out, value)?;
    Ok(out)
}

/// The exact bytes that get signed.
pub fn to_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    to_string(value).map(String::into_bytes)
}

fn write_value(out: &mut String, value: &Value) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Integer(i) => {
            let number = *i as f64;
            // Through i128 because a cast back to i64 saturates, which would
            // make i64::MAX look exact.
            let exact = number as i128 == i128::from(*i);
            if !exact && js_number(number) != i.to_string() {
                return Err(CanonicalError::InexactInteger(*i));
            }
            write_number(out, number)?;
        }
        Value::Number(f) => write_number(out, *f)?,
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item)?;
            }
            out.push(']');
        }
        Value::Object(obj) => {
            out.push('{');
            for (i, (key, val)) in obj.entries().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, val)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

fn write_number(out: &mut String, value: f64) -> Result<(), CanonicalError> {
    if value.is_nan() {
        return Err(CanonicalError::NotFinite("NaN"));
    }
    if value.is_infinite() {
        return Err(CanonicalError::NotFinite("Infinity"));
    }

    out.push_str(&js_number(value));
    Ok(())
}

/// Formats a number exactly as `JSON.stringify` would.
///
/// What gets signed is `JSON.stringify($tx)`, and the ledger verifies against
/// a RE-STRINGIFIED `$tx` - its crypto package calls `JSON.stringify` on the
/// object its HTTP layer already parsed. JavaScript's formatting is therefore
/// the specification rather than a convention, and a number written
/// differently produces a signature the ledger rejects as 1220 "Signature
/// Incorrect", with nothing in the message about numbers.
///
/// Rust disagreed in two ways:
///
/// - `Display` never uses exponent form, so `1e21` printed as
///   `1000000000000000000000` and `1e-7` as `0.0000001`.
/// - whole values went through `value as i64`, which SATURATES: `1e20`
///   printed as `9223372036854775807`, i64::MAX, rather than
///   `100000000000000000000`.
///
/// Implements ECMA-262 Number::toString. Cross-checked against
/// `JSON.stringify` on 6139 doubles including every power of ten from 1e-330
/// to 1e308.
///
/// Public so a caller can check a value before building a transaction, and so
/// the cross-language vectors run against it directly.
pub fn js_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_string(); // covers -0.0, which JavaScript prints as "0"
    }
    if value < 0.0 {
        return format!("-{}", js_number(-value));
    }

    // The SHORTEST decimal that round-trips, which Rust's LowerExp gives. When
    // two of that length are equally close LowerExp takes the upper one and
    // JavaScript the even one, as formatting to a set number of digits does.
    // At a power of two that second form may not round-trip, so it is checked.
    let shortest = format!("{value:e}");
    let places = shortest
        .split_once('e')
        .map_or(0, |(mantissa, _)| mantissa.len().saturating_sub(2));
    let even = format!("{value:.places$e}");
    let text = if even.parse() == Ok(value) {
        even
    } else {
        shortest
    };
    let (mantissa, exponent) = text.split_once('e').unwrap_or((text.as_str(), "0"));
    let exp: i32 = exponent.parse().unwrap_or(0);

    let n = exp + 1; // value == 0.<digits> * 10**n
    let stripped = mantissa.replace('.', "");
    let digits = stripped.trim_end_matches('0');
    let digits = if digits.is_empty() { "0" } else { digits };
    let k = digits.len() as i32;

    // Plain decimal while -6 < n <= 21; exponent form outside it.
    if k <= n && n <= 21 {
        return format!("{digits}{}", "0".repeat((n - k) as usize));
    }
    if n > 0 && n <= 21 {
        let at = n as usize;
        return format!("{}.{}", &digits[..at], &digits[at..]);
    }
    if n > -6 && n <= 0 {
        return format!("0.{}{digits}", "0".repeat((-n) as usize));
    }

    // Exponent form: no leading zeros, explicit "+" when positive.
    let e = n - 1;
    let head = if k == 1 {
        digits.to_string()
    } else {
        format!("{}.{}", &digits[..1], &digits[1..])
    };

    format!("{head}e{}{}", if e >= 0 { '+' } else { '-' }, e.abs())
}

/// Escapes exactly what `JSON.stringify` escapes: the two characters JSON
/// requires plus control characters below 0x20. Everything else, including
/// all non-ASCII, passes through as raw UTF-8.
fn write_string(out: &mut String, value: &str) {
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}
