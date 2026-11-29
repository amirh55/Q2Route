use q2route_core::domain_test::parse_target;

#[test]
fn accepts_plain_domain_and_urls() {
    assert_eq!(parse_target("example.com"), Ok(("example.com".into(), 443)));
    assert_eq!(
        parse_target("  https://Example.COM./path?q=1#frag  "),
        Ok(("example.com".into(), 443))
    );
    assert_eq!(
        parse_target("http://Example.com/login"),
        Ok(("example.com".into(), 80))
    );
    assert_eq!(
        parse_target("example.com:8443"),
        Ok(("example.com".into(), 8443))
    );
    assert_eq!(
        parse_target("http://example.com:8080/api"),
        Ok(("example.com".into(), 8080))
    );
}

#[test]
fn accepts_idn_and_ip_literals() {
    assert_eq!(
        parse_target("Bücher.Example."),
        Ok(("bücher.example".into(), 443))
    );
    assert_eq!(parse_target("1.2.3.4"), Ok(("1.2.3.4".into(), 443)));
    assert_eq!(parse_target("1.2.3.4:8080"), Ok(("1.2.3.4".into(), 8080)));
    assert_eq!(parse_target("[::1]:443"), Ok(("::1".into(), 443)));
    assert_eq!(parse_target("[::1]"), Ok(("::1".into(), 443)));
    assert_eq!(parse_target("::1"), Ok(("::1".into(), 443)));
    assert_eq!(
        parse_target("http://[2001:db8::1]/test"),
        Ok(("2001:db8::1".into(), 80))
    );
}

#[test]
fn rejects_invalid_targets() {
    assert!(parse_target("").is_err());
    assert!(parse_target("   ").is_err());
    assert!(parse_target("example .com").is_err());
    assert!(parse_target("example.com:65536").is_err());
    assert!(parse_target("example.com:0").is_err());
    assert!(parse_target("example.com:abc").is_err());
    assert!(parse_target(".example.com").is_err());
    assert!(parse_target("example..com").is_err());
    assert!(parse_target("-bad.example.com").is_err());
    assert!(parse_target("bad-.example.com").is_err());
    assert!(parse_target("ftp://example.com").is_err());
    assert!(parse_target("user@example.com").is_err());
    assert!(parse_target("[::1").is_err());
}
