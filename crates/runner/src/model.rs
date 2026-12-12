//! Provider adapters for model triage (ADR 0004, ADR 0008). They send the prompt and the closed
//! schema, read one answer and report usage. They never interpret the answer: the broker validates
//! it. A truncated, refused or blocked answer is reported as such, with its usage.

use std::{fmt, time::Duration};

use intel::{
    triage::{
        estimate_tokens, provider_schema, ModelClient, ModelError, ModelPrompt, ModelResponse,
        Usage,
    },
    LlmProvider, ProviderProfile,
};
use reqwest::{header, Client, StatusCode};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::time::{self, Instant};
use url::{Host, Url};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const READ_TIMEOUT: Duration = Duration::from_secs(30);
const WALL_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_RESPONSE_BYTES: usize = 256 * 1024;
const SCHEMA_NAME: &str = "triage_result";

#[derive(Debug, Error)]
pub enum ModelSetupError {
    #[error("model endpoint must be HTTPS (or numeric loopback HTTP in tests)")]
    Endpoint,
    #[error("model name contains unsupported characters")]
    Model,
    #[error("credential environment variable {0} is not set")]
    MissingCredential(String),
    #[error("could not build the HTTP client")]
    Client,
}

/// The API key. It never appears in `Debug`, errors or requests other than its auth header.
struct Credential(String);

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

#[derive(Debug)]
pub struct HttpModelClient {
    profile: ProviderProfile,
    base: Url,
    client: Client,
    credential: Credential,
}

impl HttpModelClient {
    /// Production client: HTTPS endpoint, key read from `profile.credential_env`.
    pub fn from_env(profile: ProviderProfile) -> Result<Self, ModelSetupError> {
        let name = &profile.credential_env;
        if name.is_empty()
            || !name
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        {
            return Err(ModelSetupError::MissingCredential(name.clone()));
        }
        let key = std::env::var(name)
            .ok()
            .filter(|key| !key.trim().is_empty())
            .ok_or_else(|| ModelSetupError::MissingCredential(name.clone()))?;
        Self::build(profile, key, true)
    }

    /// Test client for an in-process server on a numeric loopback HTTP origin.
    pub fn with_loopback(profile: ProviderProfile, key: String) -> Result<Self, ModelSetupError> {
        Self::build(profile, key, false)
    }

    fn build(
        profile: ProviderProfile,
        key: String,
        https_only: bool,
    ) -> Result<Self, ModelSetupError> {
        let mut base = Url::parse(&profile.endpoint).map_err(|_| ModelSetupError::Endpoint)?;
        let loopback = match base.host() {
            Some(Host::Ipv4(addr)) => addr.is_loopback(),
            Some(Host::Ipv6(addr)) => addr.is_loopback(),
            _ => false,
        };
        let scheme_ok =
            base.scheme() == "https" || (!https_only && base.scheme() == "http" && loopback);
        if !scheme_ok
            || !base.username().is_empty()
            || base.password().is_some()
            || base.query().is_some()
            || base.fragment().is_some()
        {
            return Err(ModelSetupError::Endpoint);
        }
        if !base.path().ends_with('/') {
            let path = format!("{}/", base.path());
            base.set_path(&path);
        }
        if profile.model.is_empty()
            || profile.model.len() > 128
            || !profile
                .model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_./:".contains(&b))
            || profile.model.contains("..")
        {
            return Err(ModelSetupError::Model);
        }
        let client = Client::builder()
            .use_rustls_tls()
            .https_only(https_only)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .user_agent("prometheus-worker/0.1")
            .connect_timeout(CONNECT_TIMEOUT)
            .read_timeout(READ_TIMEOUT)
            .build()
            .map_err(|_| ModelSetupError::Client)?;
        Ok(Self {
            profile,
            base,
            client,
            credential: Credential(key),
        })
    }

    fn request(&self, prompt: &ModelPrompt) -> Result<reqwest::RequestBuilder, ModelError> {
        let profile = &self.profile;
        let schema = provider_schema();
        let (path, body) = match profile.provider {
            LlmProvider::OpenAi => (
                "responses".to_owned(),
                json!({
                    "model": profile.model,
                    "input": [
                        {"role": "system", "content": prompt.system},
                        {"role": "user", "content": prompt.user},
                    ],
                    "text": {"format": {
                        "type": "json_schema", "name": SCHEMA_NAME, "schema": schema, "strict": true
                    }},
                    "max_output_tokens": profile.max_output_tokens,
                    "store": false,
                }),
            ),
            LlmProvider::OpenRouter | LlmProvider::OpenAiCompatible => {
                let mut body = json!({
                    "model": profile.model,
                    "messages": [
                        {"role": "system", "content": prompt.system},
                        {"role": "user", "content": prompt.user},
                    ],
                    "response_format": {"type": "json_schema", "json_schema": {
                        "name": SCHEMA_NAME, "schema": schema, "strict": true
                    }},
                    "max_tokens": profile.max_output_tokens,
                });
                if matches!(profile.provider, LlmProvider::OpenRouter) {
                    // Only route to providers that honour the structured-output parameters.
                    body["provider"] = json!({"require_parameters": true});
                }
                ("chat/completions".to_owned(), body)
            }
            LlmProvider::Gemini => (
                format!("models/{}:generateContent", profile.model),
                json!({
                    "systemInstruction": {"parts": [{"text": prompt.system}]},
                    "contents": [{"role": "user", "parts": [{"text": prompt.user}]}],
                    "generationConfig": {
                        "responseMimeType": "application/json",
                        "responseJsonSchema": schema,
                        "maxOutputTokens": profile.max_output_tokens,
                    },
                }),
            ),
        };
        let url = self.base.join(&path).map_err(|_| ModelError::Provider)?;
        let request = self
            .client
            .post(url)
            .header(header::ACCEPT, "application/json")
            .json(&body);
        Ok(match profile.provider {
            LlmProvider::Gemini => request.header("x-goog-api-key", &self.credential.0),
            _ => request.bearer_auth(&self.credential.0),
        })
    }

    async fn send(&self, prompt: &ModelPrompt) -> Result<Vec<u8>, ModelError> {
        let mut response = self.request(prompt)?.send().await.map_err(|error| {
            if error.is_timeout() {
                ModelError::Timeout
            } else {
                ModelError::Provider
            }
        })?;
        if response.status() != StatusCode::OK {
            return Err(ModelError::Provider);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_RESPONSE_BYTES as u64)
        {
            return Err(ModelError::Provider);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| ModelError::Provider)? {
            if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
                return Err(ModelError::Provider);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    fn parse(&self, body: &[u8], prompt: &ModelPrompt) -> Result<ModelResponse, ModelError> {
        let value: Value = serde_json::from_slice(body).map_err(|_| ModelError::Provider)?;
        let count = |pointer: &str| value.pointer(pointer).and_then(Value::as_u64);
        let (output, truncated, input_tokens, output_tokens) = match self.profile.provider {
            LlmProvider::OpenAi => {
                let mut text = String::new();
                let mut refused = false;
                for item in value["output"].as_array().into_iter().flatten() {
                    if item["type"] != "message" {
                        continue;
                    }
                    for part in item["content"].as_array().into_iter().flatten() {
                        match part["type"].as_str() {
                            Some("output_text") => {
                                text.push_str(part["text"].as_str().unwrap_or_default())
                            }
                            Some("refusal") => refused = true,
                            _ => {}
                        }
                    }
                }
                (
                    text,
                    refused || value["status"] != "completed",
                    count("/usage/input_tokens"),
                    count("/usage/output_tokens"),
                )
            }
            LlmProvider::OpenRouter | LlmProvider::OpenAiCompatible => {
                let choice = &value["choices"][0];
                (
                    choice["message"]["content"]
                        .as_str()
                        .unwrap_or_default()
                        .to_owned(),
                    choice["finish_reason"] != "stop" || !choice["message"]["refusal"].is_null(),
                    count("/usage/prompt_tokens"),
                    count("/usage/completion_tokens"),
                )
            }
            LlmProvider::Gemini => {
                let candidate = &value["candidates"][0];
                let text: String = candidate["content"]["parts"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|part| part["text"].as_str())
                    .collect();
                (
                    text,
                    candidate["finishReason"] != "STOP"
                        || !value["promptFeedback"]["blockReason"].is_null(),
                    count("/usageMetadata/promptTokenCount"),
                    // Thinking models bill thoughts as output but report them separately.
                    count("/usageMetadata/candidatesTokenCount").map(|candidates| {
                        candidates
                            .saturating_add(count("/usageMetadata/thoughtsTokenCount").unwrap_or(0))
                    }),
                )
            }
        };
        // Without reported usage, account for the reserved worst case.
        let usage = match (input_tokens, output_tokens) {
            (Some(input_tokens), Some(output_tokens)) => Usage {
                input_tokens,
                output_tokens,
            },
            _ => Usage {
                input_tokens: estimate_tokens(prompt),
                output_tokens: u64::from(self.profile.max_output_tokens),
            },
        };
        Ok(ModelResponse {
            output: output.into_bytes(),
            usage,
            truncated,
        })
    }
}

impl ModelClient for HttpModelClient {
    fn profile(&self) -> &ProviderProfile {
        &self.profile
    }

    async fn complete(&self, prompt: &ModelPrompt) -> Result<ModelResponse, ModelError> {
        let deadline = Instant::now() + WALL_TIMEOUT;
        let body = time::timeout_at(deadline, self.send(prompt))
            .await
            .map_err(|_| ModelError::Timeout)??;
        self.parse(&body, prompt)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests;
