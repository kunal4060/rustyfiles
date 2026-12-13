//! AI features with the user's own Gemini API key (Settings › Gemini API key).
//!
//! First feature: a short summary of a text file in the preview pane. Nothing leaves
//! this computer until the user asks for a summary; then the file's name and up to
//! [`MAX_CHARS`] characters of its text go to Google with the user's key.
//!
//! The pure parts (truncation, request body, response parsing, key scrubbing) are
//! separate from the one blocking HTTP call so they can be unit-tested without a key.

use std::io::Read as _;
use std::time::Duration;

/// The Gemini model. One place to change when Google moves on (model names change:
/// gemini-1.5-flash and gemini-2.0-flash are already stale).
pub const MODEL: &str = "gemini-2.5-flash";

/// How much of a file's text is sent at most, in characters. 30k characters is
/// roughly 8–10k tokens: well inside the model's window, small enough to stay
/// quick and cheap on a free-tier key.
pub const MAX_CHARS: usize = 30_000;

const ENDPOINT: &str = "https://generativelanguage.googleapis.com/v1beta/models";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AiError {
    /// No API key saved in Settings yet.
    NoKey,
    /// The file had no text to summarize.
    EmptyText,
    /// Google answered with an HTTP error: (status, plain reason, key scrubbed).
    Http(u16, String),
    /// The request never completed (offline, DNS, TLS, timeout…).
    Network(String),
    /// Google answered 200 but with no summary in it (safety block, empty reply…).
    BadResponse(String),
}

impl std::fmt::Display for AiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AiError::NoKey => write!(f, "no Gemini API key saved"),
            AiError::EmptyText => write!(f, "the file has no text"),
            AiError::Http(code, why) => write!(f, "HTTP {code}: {why}"),
            AiError::Network(why) => write!(f, "{why}"),
            AiError::BadResponse(why) => write!(f, "{why}"),
        }
    }
}

/// The first [`MAX_CHARS`] characters of `text`, and whether anything was cut.
/// Cuts on a character boundary, never inside a multi-byte character.
pub fn truncate_text(text: &str) -> (String, bool) {
    if text.chars().count() <= MAX_CHARS {
        return (text.to_string(), false);
    }
    (text.chars().take(MAX_CHARS).collect(), true)
}

/// `s` with every occurrence of the API key replaced, so an error message can
/// never carry the key onto the screen or into a log.
pub fn scrub_key(s: &str, key: &str) -> String {
    if key.is_empty() {
        return s.to_string();
    }
    s.replace(key, "•••")
}

/// The generateContent request body for summarizing `text` of the file `name`.
pub fn build_request_body(name: &str, text: &str) -> serde_json::Value {
    let prompt = format!(
        "Summarize the following file for someone browsing their files. \
         Answer in the same language as the file. Be brief: a short paragraph, \
         or 3 to 6 bullet points when the file is a list of separate items. \
         Say what the file is about and the points that matter most; do not \
         mention that you are an AI and do not repeat the file name back.\n\n\
         File name: {name}\n\n---\n{text}"
    );
    serde_json::json!({
        "contents": [{ "parts": [{ "text": prompt }] }],
        "generationConfig": { "temperature": 0.3, "maxOutputTokens": 1024 },
    })
}

/// The summary out of a generateContent response body, or why there is none.
pub fn parse_summary(body: &str) -> Result<String, AiError> {
    let v: serde_json::Value = serde_json::from_str(body)
        .map_err(|e| AiError::BadResponse(format!("unreadable reply from Google ({e})")))?;
    if let Some(err) = v.get("error") {
        let code = err.get("code").and_then(|c| c.as_u64()).unwrap_or(0) as u16;
        let message = err.get("message").and_then(|m| m.as_str()).unwrap_or("").to_string();
        return Err(AiError::Http(code, message));
    }
    let parts = v
        .get("candidates")
        .and_then(|c| c.get(0))
        .and_then(|c| c.get("content"))
        .and_then(|c| c.get("parts"))
        .and_then(|p| p.as_array());
    let text: String = parts
        .map(|parts| {
            parts
                .iter()
                .filter_map(|p| p.get("text").and_then(|t| t.as_str()))
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default();
    let text = text.trim().to_string();
    if text.is_empty() {
        // a safety block names itself in promptFeedback; anything else is just empty
        let blocked = v
            .get("promptFeedback")
            .and_then(|f| f.get("blockReason"))
            .and_then(|b| b.as_str());
        return Err(match blocked {
            Some(reason) => AiError::BadResponse(format!("Google blocked this file's text ({reason})")),
            None => AiError::BadResponse("Google sent back an empty summary".to_string()),
        });
    }
    Ok(text)
}

/// A plain reason for an HTTP status, for the pane. The server's own message is
/// kept after it when there is one (already scrubbed by the caller).
fn http_reason(code: u16) -> &'static str {
    match code {
        400 => "Google rejected the request",
        401 | 403 => "the API key was rejected — check it in Settings",
        404 => "the model was not found — it may have been retired",
        429 => "rate limit reached — wait a little and try again",
        500..=599 => "Google's side failed — try again later",
        _ => "Google answered with an error",
    }
}

fn agent() -> ureq::Agent {
    // the same TLS setup as addons::agent_with (Windows' certificate store);
    // a summary may take a while, so the body gets a full minute
    ureq::Agent::config_builder()
        .timeout_connect(Some(Duration::from_secs(15)))
        .timeout_recv_body(Some(Duration::from_secs(60)))
        .http_status_as_error(false)
        .tls_config(ureq::tls::TlsConfig::builder().root_certs(ureq::tls::RootCerts::PlatformVerifier).build())
        .build()
        .into()
}

/// Summarizes `text` (the preview's loaded text) of the file `name` with the
/// user's Gemini `key`. Blocking: call it off the UI thread. Returns the summary
/// and whether the text had to be truncated before sending.
pub fn summarize(key: &str, name: &str, text: &str) -> Result<(String, bool), AiError> {
    let key = key.trim();
    if key.is_empty() {
        return Err(AiError::NoKey);
    }
    if text.trim().is_empty() {
        return Err(AiError::EmptyText);
    }
    let (text, truncated) = truncate_text(text);
    let url = format!("{ENDPOINT}/{MODEL}:generateContent");
    let body = build_request_body(name, &text).to_string();
    let resp = agent()
        .post(&url)
        .header("x-goog-api-key", key)
        .header("Content-Type", "application/json")
        .send(body.as_str())
        .map_err(|e| AiError::Network(scrub_key(&e.to_string(), key)))?;
    let status = resp.status().as_u16();
    let mut raw = String::new();
    resp.into_body()
        .into_reader()
        .take(1 << 20)
        .read_to_string(&mut raw)
        .map_err(|e| AiError::Network(scrub_key(&e.to_string(), key)))?;
    if status != 200 {
        // the error body carries Google's own message; keep it, scrubbed
        let detail = parse_summary(&raw)
            .err()
            .and_then(|e| match e {
                AiError::Http(_, message) if !message.is_empty() => Some(message),
                _ => None,
            })
            .unwrap_or_default();
        let detail = scrub_key(&detail, key);
        let why = if detail.is_empty() {
            http_reason(status).to_string()
        } else {
            format!("{} ({})", http_reason(status), detail)
        };
        return Err(AiError::Http(status, why));
    }
    parse_summary(&raw).map(|s| (s, truncated)).map_err(|e| match e {
        AiError::Http(code, message) => AiError::Http(code, scrub_key(&message, key)),
        AiError::BadResponse(message) => AiError::BadResponse(scrub_key(&message, key)),
        other => other,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn truncation_cuts_on_a_character_boundary() {
        let (short, cut) = truncate_text("hello");
        assert_eq!(short, "hello");
        assert!(!cut);
        // multi-byte characters: the cut must not split one
        let long = "ğ".repeat(MAX_CHARS + 10);
        let (cut_text, cut) = truncate_text(&long);
        assert!(cut);
        assert_eq!(cut_text.chars().count(), MAX_CHARS);
        // exactly at the limit is not a cut
        let exact = "a".repeat(MAX_CHARS);
        let (_, cut) = truncate_text(&exact);
        assert!(!cut);
    }

    #[test]
    fn request_body_carries_the_file_and_no_key() {
        let body = build_request_body("notes.md", "the text");
        let s = body.to_string();
        assert!(s.contains("notes.md"));
        assert!(s.contains("the text"));
        assert_eq!(body["generationConfig"]["maxOutputTokens"], 1024);
        assert!(body["contents"][0]["parts"][0]["text"].as_str().unwrap().contains("Summarize"));
    }

    #[test]
    fn summary_is_read_out_of_a_normal_reply() {
        let body = r#"{"candidates":[{"content":{"parts":[{"text":"First point. "},{"text":"Second point."}],"role":"model"},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":10}}"#;
        assert_eq!(parse_summary(body).unwrap(), "First point. Second point.");
    }

    #[test]
    fn error_reply_becomes_an_http_error() {
        let body = r#"{"error":{"code":400,"message":"API key not valid. Please pass a valid API key.","status":"INVALID_ARGUMENT"}}"#;
        assert_eq!(
            parse_summary(body),
            Err(AiError::Http(400, "API key not valid. Please pass a valid API key.".to_string()))
        );
    }

    #[test]
    fn blocked_and_empty_replies_are_plain_errors() {
        let blocked = r#"{"promptFeedback":{"blockReason":"SAFETY"}}"#;
        match parse_summary(blocked) {
            Err(AiError::BadResponse(m)) => assert!(m.contains("SAFETY")),
            other => panic!("expected BadResponse, got {other:?}"),
        }
        assert!(matches!(parse_summary(r#"{"candidates":[]}"#), Err(AiError::BadResponse(_))));
        assert!(matches!(parse_summary("not json"), Err(AiError::BadResponse(_))));
    }

    #[test]
    fn no_key_and_empty_text_never_reach_the_network() {
        assert_eq!(summarize("", "a.txt", "text"), Err(AiError::NoKey));
        assert_eq!(summarize("   ", "a.txt", "text"), Err(AiError::NoKey));
        assert_eq!(summarize("some-key", "a.txt", "  \n "), Err(AiError::EmptyText));
    }

    #[test]
    fn the_key_is_scrubbed_out_of_messages() {
        assert_eq!(scrub_key("key AIzaSECRET rejected", "AIzaSECRET"), "key ••• rejected");
        assert_eq!(scrub_key("nothing here", ""), "nothing here");
        assert_eq!(scrub_key("nothing here", "AIzaSECRET"), "nothing here");
    }

    #[test]
    fn http_reasons_cover_the_common_statuses() {
        assert!(http_reason(403).contains("API key"));
        assert!(http_reason(429).contains("rate limit"));
        assert!(http_reason(503).contains("Google"));
    }
}
