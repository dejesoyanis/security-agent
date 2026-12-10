mod harness;
mod ollama;

pub use harness::{
    ChatMessage, ChatModel, ChatRequest, ChatResponse, Draft, EvidenceBlob, Harness, HarnessInput,
    ModelError, ScriptMode, ScriptedModel, ToolCall,
};
pub use ollama::OllamaModel;
