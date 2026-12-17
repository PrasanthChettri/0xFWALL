// The package (and so the crate) is named Rust_US; renaming it would move the
// binary that the tests, scripts and docs refer to.
#![allow(non_snake_case)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use tokio::signal;
use tokio::signal::unix::{SignalKind, signal};
use tokio::sync::mpsc;

use config::AppConfig;
use epbf::*;
use rules::*;

mod bindings;
mod config;
mod epbf;
mod event;
mod log_writer;
mod rules;

/// How long the poll loop backs off after the ring buffer reports an error,
/// so a broken ring buffer is logged a few times a second, not spun on.
const POLL_ERROR_BACKOFF: Duration = Duration::from_millis(500);

pub enum AppEvent {
    ReloadConfig,
    Shutdown,
}

pub async fn handle_reload(
    config: &AppConfig,
    handler: Arc<EPBFProgram>,
    tx: &log_writer::LogSender,
) {
    let rules = match Rules::load_from_file(&config.rules_path) {
        Ok(rules) => rules,
        Err(e) => {
            tx.write(format!("failed to reload rules: {e}")).await;
            return;
        }
    };
    match handler.reload_rules(rules) {
        Ok(_) => tx.write(String::from("reloaded rules")).await,
        Err(code) => {
            tx.write(format!("rule reload failed: loader returned {code}"))
                .await
        }
    };
}

#[tokio::main]
async fn main() {
    let config = match AppConfig::load_from_file("config.yaml") {
        Ok(config) => Arc::new(config),
        Err(e) => {
            eprintln!("failed to load config.yaml: {e}");
            return;
        }
    };

    // 1. Spawn the logger, getting both halves.
    let (log_tx, log_worker) = log_writer::spawn_logger(&config.log_path, 1024);

    let rules = match Rules::load_from_file(&config.rules_path) {
        Ok(rules) => rules,
        Err(e) => {
            log_tx
                .write(format!("failed to load rules, exiting: {e}"))
                .await;
            drop(log_tx);
            let _ = log_worker.shutdown().await;
            return;
        }
    };

    let handler: Arc<EPBFProgram> = match EPBFProgram::attach(&config.interface) {
        Ok(program) => program,
        Err(err) => {
            log_tx.write(format!("attach failed: {err}")).await;
            drop(log_tx);
            let _ = log_worker.shutdown().await;
            return;
        }
    };

    match handler.load_rules(rules) {
        Ok(_) => log_tx.write(String::from("loaded rules")).await,
        Err(code) => {
            log_tx
                .write(format!("failed to load rules: loader returned {code}"))
                .await;
            drop(log_tx);
            let _ = log_worker.shutdown().await;
            return;
        }
    }

    let is_main_loop_running = Arc::new(AtomicBool::new(true));

    // The central event channel
    let (tx, mut rx) = mpsc::channel::<AppEvent>(32);

    // SIGHUP Task - ONLY sends event
    let tx_hup = tx.clone();
    tokio::spawn(async move {
        let mut sighup = signal(SignalKind::hangup()).expect("Failed to bind SIGHUP");
        loop {
            sighup.recv().await;
            if tx_hup.send(AppEvent::ReloadConfig).await.is_err() {
                break;
            }
        }
    });

    // Ctrl-C Task - ONLY sends event
    let tx_ctrlc = tx.clone();
    tokio::spawn(async move {
        signal::ctrl_c()
            .await
            .expect("Failed to listen to kill signal");
        let _ = tx_ctrlc.send(AppEvent::Shutdown).await;
    });

    // Ring-buffer poll loop. It blocks in epoll_wait, so it gets its own thread.
    let r_read = is_main_loop_running.clone();
    let poll_tx = log_tx.clone();
    let poll_handler = handler.clone();
    let poll_task = tokio::task::spawn_blocking(move || {
        while r_read.load(Ordering::SeqCst) {
            if let Err(code) = poll_handler.poll_logs(50, |event| poll_tx.try_write(event)) {
                poll_tx.try_write(format!("ring buffer poll failed: {code}"));
                std::thread::sleep(POLL_ERROR_BACKOFF);
            }
        }
    });

    // Central Event Loop
    while let Some(event) = rx.recv().await {
        match event {
            AppEvent::ReloadConfig => {
                handle_reload(&config, handler.clone(), &log_tx).await;
            }
            AppEvent::Shutdown => {
                log_tx.write(String::from("Stopping service")).await;
                is_main_loop_running.store(false, Ordering::SeqCst);
                break;
            }
        }
    }

    // Wait for the polling loop to finish. A panic in it is reported, not
    // re-raised: the log writer below still has to flush.
    if let Err(err) = poll_task.await {
        log_tx
            .write(format!("poll loop ended abnormally: {err}"))
            .await;
    }

    // CRITICAL: Drop the main thread's copies of senders
    drop(tx);
    drop(log_tx);

    if let Err(err) = log_worker.shutdown().await {
        eprintln!("log writer shutdown failed: {err}");
    }
}
