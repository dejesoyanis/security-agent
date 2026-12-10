use std::time::Duration;

use async_trait::async_trait;
use serde_json::{Value, json};

use super::harness::{ChatMessage, ChatModel, ChatRequest, ChatResponse, ModelError, ToolCall};

pub struct OllamaModel {
    base: String,
    model: String,
    client: reqwest::Client,
}

impl OllamaModel {
    pub fn new(base: &str, model: &str) -> Result<Self, ModelError> {
        let base = base.trim_end_matches('/').to_string();
        let url = reqwest::Url::parse(&base).map_err(|err| ModelError::Message(err.to_string()))?;
        if url.host_str() != Some("127.0.0.1") || url.port() != Some(11434) {
            return Err(ModelError::Message(
                "Ollama bleibt auf 127.0.0.1:11434 beschränkt".into(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(180))
            .build()
            .map_err(|err| ModelError::Message(err.to_string()))?;
        Ok(Self {
            base,
            model: model.to_string(),
            client,
        })
    }
}

#[async_trait]
impl ChatModel for OllamaModel {
    async fn digest(&self) -> Result<String, ModelError> {
        let response = self
            .client
            .post(format!("{}/api/show", self.base))
            .json(&json!({ "model": self.model }))
            .send()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        let body: Value = response
            .json()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        if let Some(digest) = text_field(&body, "digest") {
            return Ok(digest);
        }
        self.digest_from_tags().await
    }

    async fn chat(&self, request: &ChatRequest) -> Result<ChatResponse, ModelError> {
        let mut payload = json!({
            "model": self.model,
            "stream": false,
            "messages": request.messages.iter().map(message_json).collect::<Vec<_>>(),
            "options": { "temperature": 0 }
        });
        if request.tools_open {
            payload["tools"] = json!([{
                "type": "function",
                "function": {
                    "name": "read_advisory",
                    "description": "Liest den gespeicherten Hersteller- oder NVD-Beleg der aktuellen Revision.",
                    "parameters": {
                        "type": "object",
                        "properties": { "source_id": { "type": "string" } },
                        "required": ["source_id"],
                        "additionalProperties": false
                    }
                }
            }]);
        } else {
            payload["format"] = draft_schema();
        }
        let response = self
            .client
            .post(format!("{}/api/chat", self.base))
            .json(&payload)
            .send()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        if !response.status().is_success() {
            return Err(ModelError::Message(format!(
                "Ollama HTTP {}",
                response.status()
            )));
        }
        let body: Value = response
            .json()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        let message = body.get("message").cloned().unwrap_or(Value::Null);
        let content = message
            .get("content")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_string();
        let mut tool_calls = Vec::new();
        if let Some(calls) = message.get("tool_calls").and_then(|value| value.as_array()) {
            for call in calls {
                let function = call.get("function").cloned().unwrap_or(Value::Null);
                let name = function
                    .get("name")
                    .and_then(|value| value.as_str())
                    .unwrap_or("")
                    .to_string();
                let arguments = function.get("arguments").cloned().unwrap_or(Value::Null);
                tool_calls.push(ToolCall { name, arguments });
            }
        }
        Ok(ChatResponse {
            content,
            tool_calls,
        })
    }
}

impl OllamaModel {
    async fn digest_from_tags(&self) -> Result<String, ModelError> {
        let response = self
            .client
            .get(format!("{}/api/tags", self.base))
            .send()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        let body: Value = response
            .json()
            .await
            .map_err(|err| ModelError::Message(err.to_string()))?;
        let Some(models) = body.get("models").and_then(|value| value.as_array()) else {
            return Ok("unavailable".into());
        };
        for model in models {
            let name = model
                .get("name")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let short = name.split(':').next().unwrap_or(name);
            if name == self.model || short == self.model {
                if let Some(digest) = text_field(model, "digest") {
                    return Ok(digest);
                }
            }
        }
        Ok("unavailable".into())
    }
}

fn text_field(value: &Value, name: &str) -> Option<String> {
    value
        .get(name)
        .and_then(|item| item.as_str())
        .filter(|item| !item.is_empty())
        .map(str::to_string)
}

fn message_json(message: &ChatMessage) -> Value {
    let mut value = json!({
        "role": message.role,
        "content": message.content,
    });
    if !message.tool_calls.is_empty() {
        value["tool_calls"] = json!(
            message
                .tool_calls
                .iter()
                .map(|call| json!({
                    "type": "function",
                    "function": { "name": call.name, "arguments": call.arguments }
                }))
                .collect::<Vec<_>>()
        );
    }
    value
}

fn draft_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "summary_de": { "type": "string" },
            "cited_evidence_ids": {
                "type": "array",
                "items": { "type": "string" }
            }
        },
        "required": ["summary_de", "cited_evidence_ids"],
        "additionalProperties": false
    })
}
