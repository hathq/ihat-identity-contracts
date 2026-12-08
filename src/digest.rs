use serde_json::Value;
use sha2::{Digest, Sha256};
use std::fmt::Write;

/// The iHAT v1 digest excludes only the top-level digest field.
pub fn record_digest(record: &Value) -> Option<String> {
    record.as_object()?;
    let mut payload = record.clone();
    payload.as_object_mut()?.remove("digest");
    let mut output = String::new();
    canonical(&payload, &mut output)?;
    Some(format!(
        "sha256:{}",
        hex::encode(Sha256::digest(output.as_bytes()))
    ))
}

fn canonical(value: &Value, output: &mut String) -> Option<()> {
    match value {
        Value::Object(object) => {
            output.push('{');
            let mut fields: Vec<_> = object.iter().collect();
            fields.sort_unstable_by_key(|(name, _)| *name);
            for (i, (key, child)) in fields.into_iter().enumerate() {
                if i > 0 {
                    output.push(',');
                }
                output.push_str(&serde_json::to_string(key).ok()?);
                output.push(':');
                canonical(child, output)?;
            }
            output.push('}');
        }
        Value::Array(items) => {
            output.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    output.push(',');
                }
                canonical(item, output)?;
            }
            output.push(']');
        }
        Value::Number(number) => {
            let spelling = number.as_str();
            if spelling.contains(['.', 'e', 'E']) {
                let value = spelling.parse::<f64>().ok()?;
                if !value.is_finite() {
                    return None;
                }
                let shortest = format!("{value:?}");
                if let Some((mantissa, exponent)) = shortest.split_once('e') {
                    let exponent = exponent.parse::<i32>().ok()?;
                    write!(output, "{mantissa}e{exponent:+03}").ok()?;
                } else {
                    output.push_str(&shortest);
                }
            } else {
                output.push_str(if spelling == "-0" { "0" } else { spelling });
            }
        }
        _ => output.push_str(&serde_json::to_string(value).ok()?),
    }
    Some(())
}
