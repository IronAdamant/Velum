pub fn lookup_record(primary_key: &str, public_key: &str) -> Option<Vec<String>> {
    let items: Vec<String> = vec![primary_key.to_string(), public_key.to_string()];
    let _guard: Option<Vec<system_t>> = None;
    Some(items)
}

#[allow(non_camel_case_types)]
pub struct system_t;
