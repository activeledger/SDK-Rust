//! Canonical key order, against the published vectors.
//!
//! What gets signed is `JSON.stringify($tx)` and the ledger verifies against a
//! re-stringified `$tx`. JavaScript writes array-index keys first in ascending
//! order and the rest in insertion order, so a signer that keeps pure
//! insertion order is refused as 1220 for `{"b":1,"2":2}`.

use activeledger::canonical::{to_string, Object, Value};

/// Turns a vector's ordered-pairs input into SDK values:
/// `{"object": [[key, value], ...]}` is an [`Object`] built in that order,
/// `{"array": [...]}` is an array and anything else is a JSON scalar.
fn build(spec: &serde_json::Value) -> Value {
    if let Some(pairs) = spec.get("object").and_then(|p| p.as_array()) {
        let mut obj = Object::new();
        for pair in pairs {
            obj.insert(pair[0].as_str().unwrap(), build(&pair[1]));
        }
        return Value::Object(obj);
    }
    if let Some(items) = spec.get("array").and_then(|a| a.as_array()) {
        return Value::Array(items.iter().map(build).collect());
    }
    match spec {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(n) => match n.as_i64() {
            Some(i) => Value::Integer(i),
            None => Value::Number(n.as_f64().unwrap()),
        },
        serde_json::Value::String(s) => Value::String(s.clone()),
        other => panic!("unexpected vector input {other}"),
    }
}

#[test]
fn key_order_matches_the_reference() {
    let raw = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/data/key-order-vectors.json"
    ))
    .expect("key-order-vectors.json");
    let doc: serde_json::Value = serde_json::from_str(&raw).expect("key order vector json");
    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert!(!vectors.is_empty(), "the test would pass by not running");

    for v in vectors {
        let name = v["name"].as_str().unwrap();
        let got = to_string(&build(&v["input"])).unwrap();
        assert_eq!(got, v["expected"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn reordering_does_not_change_the_object() {
    let obj = Object::new().set("b", 1).set("2", 2);
    assert_eq!(to_string(&obj.clone().into()).unwrap(), r#"{"2":2,"b":1}"#);
    assert_eq!(obj.keys(), ["b", "2"]);
}
