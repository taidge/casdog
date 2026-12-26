use super::*;

#[test]
fn policy_array_is_parsed() {
    let policy = policy_from_value(&json!(["p", "parity-user", "parity-object", "read"])).unwrap();
    assert_eq!(
        (
            policy.ptype.as_str(),
            policy.v0.as_str(),
            policy.v1.as_str(),
            policy.v2.as_str()
        ),
        ("p", "parity-user", "parity-object", "read")
    );
}
