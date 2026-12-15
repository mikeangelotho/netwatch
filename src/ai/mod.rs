pub mod client;
pub mod heuristics;
pub mod tools;

pub use client::{parse_ai_assessment_json, start_ai_engine, AiEngineChannels, AiEngineGuard};
pub use heuristics::{classify_ip_scope, evaluate_traffic, HeuristicEval, HeuristicInput};
pub use tools::{chat_tool_definitions, execute_tool_call};
