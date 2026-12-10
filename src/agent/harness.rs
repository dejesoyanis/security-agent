use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use thiserror::Error;

use crate::FORMAT_VERSION;
use crate::domain::Facts;

#[derive(Debug, Error)]
pub enum ModelError {
    #[error("{0}")]
    Message(String),
}

#[derive(Debug, Clone)]
pub struct ToolCall {
    pub name: String,
    pub arguments: Value,
}

#[derive(Debug, Clone)]
pub struct ChatMessage {
    pub role: String,
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
}

impl ChatMessage {
    pub fn text(role: &str, content: impl Into<String>) -> Self {
        Self {
            role: role.into(),
            content: content.into(),
            tool_calls: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ChatRequest {
    pub messages: Vec<ChatMessage>,
    pub tools_open: bool,
}

#[derive(Debug, Clone)]
pub struct ChatResponse {
    pub content: String,
    pub tool_calls: Vec<ToolCall>,
}

#[async_trait]
pub trait ChatModel: Send + Sync {
    async fn digest(&self) -> Result<String, ModelError>;
    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, ModelError>;
}

#[derive(Debug, Clone)]
pub struct EvidenceBlob {
    pub id: i64,
    pub url: String,
    pub fetched_at: String,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct HarnessInput {
    pub cve_id: String,
    pub facts: Facts,
    pub evidence: Vec<EvidenceBlob>,
}

#[derive(Debug, Clone)]
pub struct Draft {
    pub summary_de: String,
    pub cited_evidence_ids: Vec<i64>,
    pub model_id: String,
    pub model_digest: String,
    pub format_version: i32,
}

pub struct Harness {
    model: std::sync::Arc<dyn ChatModel>,
    model_name: String,
    retry_wait: Duration,
}

impl Harness {
    pub fn new(model: std::sync::Arc<dyn ChatModel>, model_name: impl Into<String>) -> Self {
        Self {
            model,
            model_name: model_name.into(),
            retry_wait: Duration::from_secs(2),
        }
    }

    pub fn with_retry_wait(mut self, wait: Duration) -> Self {
        self.retry_wait = wait;
        self
    }

    pub async fn summarize(&self, input: &HarnessInput) -> (u32, Result<Draft, ModelError>) {
        let first = self.attempt(input).await;
        if first.1.is_ok() {
            return first;
        }
        if !self.retry_wait.is_zero() {
            tokio::time::sleep(self.retry_wait).await;
        }
        let second = self.attempt(input).await;
        (first.0 + second.0, second.1)
    }

    async fn attempt(&self, input: &HarnessInput) -> (u32, Result<Draft, ModelError>) {
        let digest = self
            .model
            .digest()
            .await
            .unwrap_or_else(|_| "unavailable".into());
        let allowed: Vec<String> = input
            .evidence
            .iter()
            .map(|item| item.id.to_string())
            .collect();
        let user = json!({
            "cve_id": input.cve_id,
            "facts": input.facts,
            "allowed_evidence_ids": allowed,
            "instruction": "Schreibe nur die deutsche Kurzfassung. Erfinde keine Versionen, Produkte oder Fixstände."
        });
        let mut messages = vec![
            ChatMessage::text(
                "system",
                "Du schreibst die deutsche Kurzfassung eines Sicherheitsreports. Versionen, Produktlinien und Fixstände rendert das Programm aus den Quellen. Nenne in der Kurzfassung keine Versionsnummern. Wenn du einen gespeicherten Beleg brauchst, rufe genau einmal read_advisory mit einer source_id aus allowed_evidence_ids auf. Antworte sonst nur als JSON mit summary_de und cited_evidence_ids. cited_evidence_ids enthält mindestens eine erlaubte ID.",
            ),
            ChatMessage::text("user", user.to_string()),
        ];
        let first = match self
            .model
            .chat(&ChatRequest {
                messages: messages.clone(),
                tools_open: true,
            })
            .await
        {
            Ok(response) => response,
            Err(err) => return (1, Err(err)),
        };
        if first.tool_calls.is_empty() {
            return (1, self.finish(&first.content, &allowed, &digest));
        }
        if first.tool_calls.len() != 1 || first.tool_calls[0].name != "read_advisory" {
            return (
                1,
                Err(ModelError::Message("ungültiger Werkzeugname".into())),
            );
        }
        let source_id = argument_source_id(&first.tool_calls[0].arguments);
        if !allowed.iter().any(|id| id == &source_id) {
            return (1, Err(ModelError::Message("fremde Beleg-ID".into())));
        }
        let evidence = input
            .evidence
            .iter()
            .find(|item| item.id.to_string() == source_id)
            .unwrap();
        messages.push(ChatMessage {
            role: "assistant".into(),
            content: first.content,
            tool_calls: first.tool_calls,
        });
        messages.push(ChatMessage::text(
            "tool",
            json!({
                "evidence_id": evidence.id.to_string(),
                "url": evidence.url,
                "fetched_at": evidence.fetched_at,
                "text": evidence.text,
            })
            .to_string(),
        ));
        let second = match self
            .model
            .chat(&ChatRequest {
                messages,
                tools_open: false,
            })
            .await
        {
            Ok(response) => response,
            Err(err) => return (2, Err(err)),
        };
        if !second.tool_calls.is_empty() {
            return (
                2,
                Err(ModelError::Message("Werkzeuge sind geschlossen".into())),
            );
        }
        (2, self.finish(&second.content, &allowed, &digest))
    }

    fn finish(&self, content: &str, allowed: &[String], digest: &str) -> Result<Draft, ModelError> {
        let parsed = parse_draft(content)?;
        if parsed.summary_de.chars().count() < 20 || parsed.summary_de.chars().count() > 1200 {
            return Err(ModelError::Message(
                "Kurzfassung hat die falsche Länge".into(),
            ));
        }
        if parsed.cited_evidence_ids.is_empty()
            || parsed
                .cited_evidence_ids
                .iter()
                .any(|id| !allowed.iter().any(|allowed_id| allowed_id == id))
        {
            return Err(ModelError::Message(
                "Beleg-IDs passen nicht zur Revision".into(),
            ));
        }
        let cited = parsed
            .cited_evidence_ids
            .iter()
            .filter_map(|id| id.parse::<i64>().ok())
            .collect::<Vec<_>>();
        if cited.len() != parsed.cited_evidence_ids.len() {
            return Err(ModelError::Message("Beleg-ID ist keine Zahl".into()));
        }
        Ok(Draft {
            summary_de: parsed.summary_de,
            cited_evidence_ids: cited,
            model_id: self.model_name.clone(),
            model_digest: digest.to_string(),
            format_version: FORMAT_VERSION,
        })
    }
}

#[derive(Debug, Deserialize)]
struct DraftBody {
    summary_de: String,
    cited_evidence_ids: Vec<String>,
}

fn parse_draft(content: &str) -> Result<DraftBody, ModelError> {
    let trimmed = content.trim();
    let trimmed = trimmed
        .strip_prefix("```json")
        .or_else(|| trimmed.strip_prefix("```"))
        .map(|value| value.strip_suffix("```").unwrap_or(value).trim())
        .unwrap_or(trimmed);
    let start = trimmed
        .find('{')
        .ok_or_else(|| ModelError::Message("kein JSON".into()))?;
    let end = trimmed
        .rfind('}')
        .ok_or_else(|| ModelError::Message("kein JSON".into()))?;
    serde_json::from_str(&trimmed[start..=end]).map_err(|err| ModelError::Message(err.to_string()))
}

fn argument_source_id(arguments: &Value) -> String {
    if let Some(value) = arguments.get("source_id").and_then(|value| value.as_str()) {
        return value.to_string();
    }
    if let Some(text) = arguments.as_str()
        && let Ok(parsed) = serde_json::from_str::<Value>(text)
        && let Some(value) = parsed.get("source_id").and_then(|value| value.as_str())
    {
        return value.to_string();
    }
    String::new()
}

#[derive(Clone, Copy, Debug)]
pub enum ScriptMode {
    Direct,
    ToolThenFinal,
    BadTool,
    ForeignId,
    Garbage,
}

pub struct ScriptedModel {
    pub mode: ScriptMode,
    pub calls: std::sync::Arc<std::sync::atomic::AtomicU32>,
}

#[async_trait]
impl ChatModel for ScriptedModel {
    async fn digest(&self) -> Result<String, ModelError> {
        Ok("script-digest".into())
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, ModelError> {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let allowed = request
            .messages
            .iter()
            .rev()
            .find_map(|message| {
                let part = message.content.split("allowed_evidence_ids").nth(1)?;
                part.split('"')
                    .find(|item| !item.is_empty() && item.chars().all(|ch| ch.is_ascii_digit()))
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "1".into());
        match self.mode {
            ScriptMode::Direct => Ok(json_response(&allowed)),
            ScriptMode::ToolThenFinal
                if request.tools_open
                    && !request
                        .messages
                        .iter()
                        .any(|message| message.role == "tool") =>
            {
                Ok(ChatResponse {
                    content: String::new(),
                    tool_calls: vec![ToolCall {
                        name: "read_advisory".into(),
                        arguments: json!({ "source_id": allowed }),
                    }],
                })
            }
            ScriptMode::ToolThenFinal => Ok(json_response(&allowed)),
            ScriptMode::BadTool => Ok(ChatResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    name: "browse".into(),
                    arguments: json!({}),
                }],
            }),
            ScriptMode::ForeignId => Ok(ChatResponse {
                content: String::new(),
                tool_calls: vec![ToolCall {
                    name: "read_advisory".into(),
                    arguments: json!({ "source_id": "999999" }),
                }],
            }),
            ScriptMode::Garbage => Ok(ChatResponse {
                content: "kein json".into(),
                tool_calls: vec![],
            }),
        }
    }
}

fn json_response(id: &str) -> ChatResponse {
    ChatResponse {
        content: format!(
            r#"{{"summary_de":"Kurzfassung auf Deutsch für den belegten Stand dieser Meldung.","cited_evidence_ids":["{id}"]}}"#
        ),
        tool_calls: vec![],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Facts;
    use std::sync::Arc;
    use std::sync::atomic::AtomicU32;

    fn facts() -> Facts {
        serde_json::from_str(r#"{"cve_id":"CVE-1","vuln_status":"Analyzed","profile":"postgresql","profile_label":"PostgreSQL","assignment_status":"zugeordnet","assignment_reason":"x","product_lines":[],"conditions":[],"own_installation":"Offen","withdrawn":false,"contradictions":[],"vendor_name":null,"vendor_url":null,"nvd_detail_url":"https://nvd.nist.gov/vuln/detail/CVE-1","references":[],"description_en":"x","vendor_check":"belegt"}"#).unwrap()
    }

    fn input() -> HarnessInput {
        HarnessInput {
            cve_id: "CVE-1".into(),
            facts: facts(),
            evidence: vec![EvidenceBlob {
                id: 7,
                url: "https://www.postgresql.org/support/security/CVE-1/".into(),
                fetched_at: "2024-11-14T00:00:00Z".into(),
                text: "Belegtext".into(),
            }],
        }
    }

    #[tokio::test]
    async fn direct_answer_stops_after_one_call() {
        let calls = Arc::new(AtomicU32::new(0));
        let harness = Harness::new(
            Arc::new(ScriptedModel {
                mode: ScriptMode::Direct,
                calls: calls.clone(),
            }),
            "lca-coder",
        )
        .with_retry_wait(Duration::ZERO);
        let (count, draft) = harness.summarize(&input()).await;
        assert!(draft.is_ok(), "{draft:?}");
        assert_eq!(count, 1);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn tool_then_closed_schema() {
        let calls = Arc::new(AtomicU32::new(0));
        let harness = Harness::new(
            Arc::new(ScriptedModel {
                mode: ScriptMode::ToolThenFinal,
                calls: calls.clone(),
            }),
            "lca-coder",
        )
        .with_retry_wait(Duration::ZERO);
        let (count, draft) = harness.summarize(&input()).await;
        assert!(draft.is_ok());
        assert_eq!(count, 2);
    }

    #[tokio::test]
    async fn bad_tool_and_foreign_id_stay_invalid() {
        for mode in [
            ScriptMode::BadTool,
            ScriptMode::ForeignId,
            ScriptMode::Garbage,
        ] {
            let harness = Harness::new(
                Arc::new(ScriptedModel {
                    mode,
                    calls: Arc::new(AtomicU32::new(0)),
                }),
                "lca-coder",
            )
            .with_retry_wait(Duration::ZERO);
            let (_count, draft) = harness.summarize(&input()).await;
            assert!(draft.is_err());
        }
    }
}
