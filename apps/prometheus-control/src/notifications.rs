use std::{env, future::Future, sync::Arc, time::Duration};

use anyhow::{anyhow, ensure, Result};
use domain::{CollectionCompleteness, DeltaCounts};
use teloxide::{
    payloads::{AnswerCallbackQuerySetters, GetUpdatesSetters, SendMessageSetters},
    prelude::{Bot, Requester},
    requests::Request,
    types::{
        AllowedUpdate, CallbackQuery, ChatId, InlineKeyboardButton, InlineKeyboardMarkup,
        UpdateKind,
    },
};

use crate::review::{Delivery, ReviewDesk, ReviewPrompt, WorkerReviewClient};
use tokio::sync::mpsc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Notice {
    WorkerUnavailable,
    WorkerRecovered,
    PassiveDeltas(CollectionCompleteness, DeltaCounts),
}

pub struct NoticeReceivers {
    pub(crate) summaries: mpsc::Receiver<Notice>,
    pub(crate) watchdog: mpsc::Receiver<Notice>,
}

impl Notice {
    fn render(self) -> String {
        match self {
            Self::WorkerUnavailable => "Prometheus worker heartbeat expired".to_owned(),
            Self::WorkerRecovered => "Prometheus worker heartbeat recovered".to_owned(),
            Self::PassiveDeltas(completeness, delta) => {
                let completeness = match completeness {
                    CollectionCompleteness::Complete => "complete",
                    CollectionCompleteness::Partial => "partial",
                };
                format!(
                    "Prometheus passive inventory ({completeness})\nNew {}\nReactivated {}\nScope changes {}\nChanged {}\nAbsent {}",
                    delta.new_assets,
                    delta.reactivated_assets,
                    delta.scope_changes,
                    delta.changed_assets,
                    delta.absent_assets,
                )
            }
        }
    }
}

trait Transport {
    fn notify(&self, notice: Notice) -> impl Future<Output = bool> + Send;
}

struct LocalTransport;

impl Transport for LocalTransport {
    async fn notify(&self, notice: Notice) -> bool {
        eprintln!("{}", notice.render());
        true
    }
}

pub struct Telegram {
    bot: Bot,
    chat_id: ChatId,
    reviews: Option<(Arc<ReviewDesk>, WorkerReviewClient)>,
}

impl Telegram {
    pub fn from_environment() -> Result<Option<Self>> {
        let token = env::var_os("PROMETHEUS_TELEGRAM_TOKEN");
        let chat_id = env::var_os("PROMETHEUS_TELEGRAM_CHAT_ID");
        let (token, chat_id) = match (token, chat_id) {
            (None, None) => return Ok(None),
            (Some(token), Some(chat_id)) => (token, chat_id),
            _ => {
                return Err(anyhow!(
                    "Telegram requires both its token and notification chat ID"
                ))
            }
        };
        let token = token
            .into_string()
            .map_err(|_| anyhow!("invalid Telegram token"))?;
        ensure!(valid_token(&token), "invalid Telegram token");
        let chat_id = chat_id
            .to_str()
            .and_then(|value| value.parse::<i64>().ok())
            .filter(|id| *id != 0)
            .ok_or_else(|| anyhow!("invalid Telegram notification chat ID"))?;
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .timeout(Duration::from_secs(40))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|_| anyhow!("could not configure Telegram transport"))?;
        Ok(Some(Self {
            bot: Bot::with_client(token, client),
            chat_id: ChatId(chat_id),
            reviews: None,
        }))
    }

    /// Enable review buttons: clicks become signed confirmations delivered to the worker.
    pub fn with_reviews(mut self, desk: Arc<ReviewDesk>, worker: WorkerReviewClient) -> Self {
        self.reviews = Some((desk, worker));
        self
    }

    async fn send_prompt(&self, prompt: &ReviewPrompt) -> bool {
        let keyboard = InlineKeyboardMarkup::new([[InlineKeyboardButton::callback(
            "Aprovar",
            prompt.callback_data.clone(),
        )]]);
        let request = self
            .bot
            .send_message(self.chat_id, prompt.render(unix_now()))
            .reply_markup(keyboard);
        matches!(
            tokio::time::timeout(Duration::from_secs(5), request.send()).await,
            Ok(Ok(_))
        )
    }

    async fn handle_callback(&self, query: CallbackQuery) {
        let answer = match (&self.reviews, query.data.as_deref(), query.message.as_ref()) {
            (Some((desk, worker)), Some(data), Some(message))
                if message.chat().id == self.chat_id =>
            {
                let user = i64::try_from(query.from.id.0).unwrap_or(0);
                match desk.confirm(data, user, message.chat().id.0, unix_now()) {
                    Ok(envelope) => {
                        let delivery = worker.deliver(&envelope).await;
                        if delivery.is_final() {
                            desk.settle(data);
                        }
                        match delivery {
                            Delivery::Consumed => "Aprovado".to_owned(),
                            Delivery::Refused(reason) => format!("Recusado: {reason}"),
                            Delivery::Unavailable => {
                                "Worker indisponível; tente de novo".to_owned()
                            }
                        }
                    }
                    Err(error) => format!("Recusado: {error:?}"),
                }
            }
            _ => "Recusado".to_owned(),
        };
        let request = self.bot.answer_callback_query(query.id).text(answer);
        let _ = tokio::time::timeout(Duration::from_secs(5), request.send()).await;
    }

    pub async fn poll(&self) {
        let mut offset = 0;
        let mut failures = 0;
        loop {
            let result = self
                .bot
                .get_updates()
                .offset(offset)
                .limit(16)
                .timeout(30)
                .allowed_updates([AllowedUpdate::Message, AllowedUpdate::CallbackQuery])
                .await;
            match result {
                Ok(updates) => {
                    failures = 0;
                    // Messages are acknowledged and ignored. Only review button presses act.
                    for update in &updates {
                        if let UpdateKind::CallbackQuery(query) = &update.kind {
                            self.handle_callback(query.clone()).await;
                        }
                    }
                    // Acknowledge messages without processing their content or taking an action.
                    if let Some(last) = updates.iter().map(|update| update.id).max() {
                        let Some(next_offset) = i32::try_from(last.0)
                            .ok()
                            .and_then(|value| value.checked_add(1))
                        else {
                            eprintln!("invalid Telegram long polling offset");
                            tokio::time::sleep(Duration::from_secs(60)).await;
                            continue;
                        };
                        offset = next_offset;
                    }
                }
                Err(_) => {
                    failures += 1;
                    if failures == 3 {
                        eprintln!("Telegram long polling failed");
                        tokio::time::sleep(Duration::from_secs(60)).await;
                        failures = 0;
                    } else {
                        tokio::time::sleep(Duration::from_secs(2 * failures)).await;
                    }
                }
            }
        }
    }
}

impl Transport for Telegram {
    async fn notify(&self, notice: Notice) -> bool {
        let request = self.bot.send_message(self.chat_id, notice.render());
        matches!(
            tokio::time::timeout(Duration::from_secs(5), request.send()).await,
            Ok(Ok(_))
        )
    }
}

fn valid_token(token: &str) -> bool {
    token.len() <= 128
        && token.split_once(':').is_some_and(|(id, secret)| {
            !id.is_empty()
                && id.bytes().all(|byte| byte.is_ascii_digit())
                && !secret.is_empty()
                && secret
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        })
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Sends review prompts. Implemented by Telegram and by test doubles.
pub(crate) trait PromptTransport {
    fn send_prompt(&self, prompt: &ReviewPrompt) -> impl Future<Output = bool> + Send;
    /// Whether the approval behind the prompt can still be pressed.
    fn still_pending(&self, prompt: &ReviewPrompt, now: u64) -> bool;
}

impl PromptTransport for Telegram {
    fn send_prompt(&self, prompt: &ReviewPrompt) -> impl Future<Output = bool> + Send {
        Telegram::send_prompt(self, prompt)
    }

    fn still_pending(&self, prompt: &ReviewPrompt, now: u64) -> bool {
        self.reviews
            .as_ref()
            .is_some_and(|(desk, _)| desk.is_pending(&prompt.callback_data, now))
    }
}

/// A worker announcement is answered once and repeated announcements are duplicates, so the
/// control plane retries a failed prompt itself, until it is sent, settled or expired.
const PROMPT_ATTEMPTS: u32 = 6;
const PROMPT_RETRY_CAPACITY: usize = 64;
const PROMPT_RETRY_MAX_DELAY: Duration = Duration::from_secs(300);

struct Retry {
    prompt: ReviewPrompt,
    attempts: u32,
    due: tokio::time::Instant,
}

/// Ask for each announced approval. Without Telegram the request is only logged.
pub async fn drain_review_prompts(
    prompts: mpsc::Receiver<ReviewPrompt>,
    telegram: Option<&Telegram>,
) {
    match telegram {
        Some(telegram) => deliver_prompts(prompts, telegram, Duration::from_secs(5)).await,
        None => {
            let mut prompts = prompts;
            while let Some(prompt) = prompts.recv().await {
                eprintln!(
                    "review pending without Telegram delivery: {}",
                    prompt.approval_id
                );
            }
        }
    }
}

pub(crate) async fn deliver_prompts(
    mut prompts: mpsc::Receiver<ReviewPrompt>,
    transport: &impl PromptTransport,
    base_delay: Duration,
) {
    let mut retries: Vec<Retry> = Vec::new();
    let mut open = true;
    while open || !retries.is_empty() {
        let next_due = retries.iter().map(|retry| retry.due).min();
        let (prompt, attempts) = tokio::select! {
            received = prompts.recv(), if open => match received {
                Some(prompt) => (prompt, 0),
                None => {
                    open = false;
                    continue;
                }
            },
            () = sleep_until_due(next_due) => {
                let now = tokio::time::Instant::now();
                let Some(index) = retries.iter().position(|retry| retry.due <= now) else {
                    continue;
                };
                let retry = retries.swap_remove(index);
                (retry.prompt, retry.attempts)
            }
        };
        if !transport.still_pending(&prompt, unix_now()) {
            continue;
        }
        if transport.send_prompt(&prompt).await {
            continue;
        }
        let attempts = attempts + 1;
        if attempts >= PROMPT_ATTEMPTS || retries.len() >= PROMPT_RETRY_CAPACITY {
            eprintln!(
                "review pending without Telegram delivery: {}",
                prompt.approval_id
            );
            continue;
        }
        let delay = base_delay
            .saturating_mul(1 << (attempts - 1))
            .min(PROMPT_RETRY_MAX_DELAY);
        retries.push(Retry {
            prompt,
            attempts,
            due: tokio::time::Instant::now() + delay,
        });
    }
}

async fn sleep_until_due(due: Option<tokio::time::Instant>) {
    match due {
        Some(due) => tokio::time::sleep_until(due).await,
        None => std::future::pending().await,
    }
}

pub async fn drain_notifications(receivers: NoticeReceivers, telegram: Option<&Telegram>) {
    match telegram {
        Some(telegram) => dispatch_all(receivers, telegram).await,
        None => dispatch_all(receivers, &LocalTransport).await,
    }
}

async fn dispatch_all(receivers: NoticeReceivers, transport: &impl Transport) {
    tokio::join!(
        dispatch(receivers.watchdog, transport),
        dispatch(receivers.summaries, transport),
    );
}

async fn dispatch(mut receiver: mpsc::Receiver<Notice>, transport: &impl Transport) {
    while let Some(notice) = receiver.recv().await {
        if !transport.notify(notice).await {
            eprintln!("notification delivery failed\n{}", notice.render());
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use anyhow::Result;

    use super::*;

    #[derive(Default)]
    struct MockTransport(Mutex<Vec<String>>);

    impl Transport for MockTransport {
        async fn notify(&self, notice: Notice) -> bool {
            let Ok(mut addressed) = self.0.lock() else {
                return false;
            };
            addressed.push(notice.render());
            true
        }
    }

    #[tokio::test]
    async fn dispatch_sends_only_redacted_aggregate_notices() -> Result<()> {
        let (sender, receiver) = mpsc::channel(3);
        sender.try_send(Notice::WorkerUnavailable)?;
        sender.try_send(Notice::WorkerRecovered)?;
        sender.try_send(Notice::PassiveDeltas(
            CollectionCompleteness::Partial,
            DeltaCounts {
                scope_changes: 1,
                ..DeltaCounts::default()
            },
        ))?;
        drop(sender);
        let mock = MockTransport::default();
        dispatch(receiver, &mock).await;
        let messages = mock.0.into_inner().map_err(|_| anyhow!("mock state"))?;
        assert_eq!(messages.len(), 3);
        assert_eq!(messages[0], "Prometheus worker heartbeat expired");
        assert_eq!(messages[1], "Prometheus worker heartbeat recovered");
        assert!(messages[2].contains("Scope changes 1"));
        assert!(messages[2].contains("partial"));
        Ok(())
    }

    struct FlakyPrompts {
        failures_left: Mutex<u32>,
        sent: Mutex<Vec<String>>,
        attempts: Mutex<u32>,
        pending: Mutex<bool>,
    }

    impl FlakyPrompts {
        fn new(failures: u32) -> Self {
            Self {
                failures_left: Mutex::new(failures),
                sent: Mutex::new(Vec::new()),
                attempts: Mutex::new(0),
                pending: Mutex::new(true),
            }
        }
    }

    impl PromptTransport for FlakyPrompts {
        async fn send_prompt(&self, prompt: &ReviewPrompt) -> bool {
            let (Ok(mut failures), Ok(mut sent), Ok(mut attempts)) = (
                self.failures_left.lock(),
                self.sent.lock(),
                self.attempts.lock(),
            ) else {
                return false;
            };
            *attempts += 1;
            if *failures > 0 {
                *failures -= 1;
                return false;
            }
            sent.push(prompt.approval_id.clone());
            true
        }

        fn still_pending(&self, _prompt: &ReviewPrompt, _now: u64) -> bool {
            self.pending.lock().is_ok_and(|pending| *pending)
        }
    }

    fn prompt(id: &str) -> ReviewPrompt {
        ReviewPrompt {
            callback_data: format!("approve:{id}"),
            approval_id: id.to_owned(),
            operation_hash: "op".to_owned(),
            expires_at: u64::MAX,
        }
    }

    #[tokio::test]
    async fn failed_prompts_are_retried_until_sent() -> Result<()> {
        let (sender, receiver) = mpsc::channel(4);
        sender.try_send(prompt("ap-1"))?;
        sender.try_send(prompt("ap-2"))?;
        drop(sender);
        let transport = FlakyPrompts::new(3);
        deliver_prompts(receiver, &transport, Duration::from_millis(1)).await;
        let mut sent = transport.sent.into_inner().map_err(|_| anyhow!("state"))?;
        sent.sort();
        assert_eq!(sent, ["ap-1", "ap-2"]);
        assert_eq!(
            transport
                .attempts
                .into_inner()
                .map_err(|_| anyhow!("state"))?,
            5
        );
        Ok(())
    }

    #[tokio::test]
    async fn retries_are_bounded_and_stop_once_settled() -> Result<()> {
        let (sender, receiver) = mpsc::channel(1);
        sender.try_send(prompt("ap-1"))?;
        drop(sender);
        let transport = FlakyPrompts::new(u32::MAX);
        deliver_prompts(receiver, &transport, Duration::from_millis(1)).await;
        assert_eq!(
            *transport.attempts.lock().map_err(|_| anyhow!("state"))?,
            PROMPT_ATTEMPTS
        );

        let (sender, receiver) = mpsc::channel(1);
        sender.try_send(prompt("ap-2"))?;
        drop(sender);
        let settled = FlakyPrompts::new(u32::MAX);
        *settled.pending.lock().map_err(|_| anyhow!("state"))? = false;
        deliver_prompts(receiver, &settled, Duration::from_millis(1)).await;
        assert_eq!(*settled.attempts.lock().map_err(|_| anyhow!("state"))?, 0);
        Ok(())
    }
}
