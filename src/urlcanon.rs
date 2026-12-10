use url::Url;

#[derive(Debug)]
pub struct CanonError;

pub fn canonical_url(raw: &str) -> Result<Url, CanonError> {
    let mut url = Url::parse(raw.trim()).map_err(|_| CanonError)?;
    if url.scheme() != "https" && url.scheme() != "http" {
        return Err(CanonError);
    }
    url.set_fragment(None);
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    pairs.sort();
    url.set_query(None);
    if !pairs.is_empty() {
        let mut serializer = url.query_pairs_mut();
        for (key, value) in pairs {
            serializer.append_pair(&key, &value);
        }
    }
    Ok(url)
}

pub fn host_of(url: &Url) -> String {
    url.host_str().unwrap_or("").to_ascii_lowercase()
}
