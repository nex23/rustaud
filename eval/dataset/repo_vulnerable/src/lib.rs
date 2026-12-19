// Comment example: "AKIAIOSFODNN7EXAMPLE"

#[cfg(test)]
mod tests {
    #[test]
    fn uses_synthetic_fixture() {
        let key = "AKIAIOSFODNN7EXAMPLE";
        assert_eq!(key.len(), 20);
    }
}
