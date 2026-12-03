use std::fs::File;
use std::io::{BufWriter, Read, Result as IoResult, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use tauri::{AppHandle, Emitter, State};

use ombracrux_core::crypto::CHUNK_SIZE;

pub(crate) const IO_BUFFER_BYTES: usize = CHUNK_SIZE + 64;
pub(crate) const CANCELLED_MESSAGE: &str = "Operation cancelled by user.";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CloseAction {
    AllowClose,
    WaitAndDestroy,
    AlreadyClosing,
}

#[derive(Clone, Default)]
pub(crate) struct OperationControl {
    inner: Arc<OperationControlInner>,
}

#[derive(Default)]
struct OperationControlInner {
    next_id: AtomicU64,
    state: Mutex<ControlState>,
    idle_cv: Condvar,
}

#[derive(Default)]
struct ControlState {
    active: Option<ActiveOperation>,
    closing: bool,
}

struct ActiveOperation {
    id: u64,
    cancel: Arc<AtomicBool>,
}

/// RAII token for an active Split / Verify / Restore job.
/// Guarantees that finishing, erroring, or panicking releases the slot
/// only if this operation's ID still owns it, preventing cancel-vs-start races.
pub(crate) struct OperationLease {
    id: u64,
    cancel: Arc<AtomicBool>,
    inner: Arc<OperationControlInner>,
}

impl OperationControl {
    pub(crate) fn begin(&self) -> Result<OperationLease, String> {
        let mut guard = self
            .inner
            .state
            .lock()
            .map_err(|_| "Operation state lock was poisoned.".to_string())?;

        if guard.closing {
            return Err("Application is closing.".to_string());
        }

        if guard.active.is_some() {
            return Err("Another operation is already in progress.".to_string());
        }

        let id = self.inner.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let cancel = Arc::new(AtomicBool::new(false));

        guard.active = Some(ActiveOperation {
            id,
            cancel: Arc::clone(&cancel),
        });

        Ok(OperationLease {
            id,
            cancel,
            inner: Arc::clone(&self.inner),
        })
    }

    pub(crate) fn request_cancel(&self) -> Result<bool, String> {
        let guard = self
            .inner
            .state
            .lock()
            .map_err(|_| "Operation state lock was poisoned.".to_string())?;

        if let Some(op) = guard.active.as_ref() {
            op.cancel.store(true, Ordering::Release);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub(crate) fn request_cancel_for_close(&self) -> CloseAction {
        let Ok(mut guard) = self.inner.state.lock() else {
            return CloseAction::AllowClose;
        };

        if let Some(op) = guard.active.as_ref() {
            op.cancel.store(true, Ordering::Release);
            if guard.closing {
                CloseAction::AlreadyClosing
            } else {
                guard.closing = true;
                CloseAction::WaitAndDestroy
            }
        } else {
            CloseAction::AllowClose
        }
    }

    pub(crate) fn wait_until_idle(&self, timeout: Duration) -> bool {
        let Ok(mut guard) = self.inner.state.lock() else {
            return true;
        };

        let deadline = Instant::now() + timeout;
        while guard.active.is_some() {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return false;
            }
            match self.inner.idle_cv.wait_timeout(guard, remaining) {
                Ok((next_guard, _)) => guard = next_guard,
                Err(_) => return true,
            }
        }
        true
    }
}

impl OperationLease {
    pub(crate) fn cancel_token(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.cancel.load(Ordering::Acquire)
    }
}

impl Drop for OperationLease {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.state.lock()
            && guard.active.as_ref().is_some_and(|op| op.id == self.id)
        {
            guard.active = None;
            self.inner.idle_cv.notify_all();
        }
    }
}

#[derive(Clone, serde::Serialize)]
pub(crate) struct ProgressPayload {
    pub(crate) percent: f64,
    pub(crate) eta_seconds: f64,
}

pub(crate) struct ProgressWriter<'a> {
    pub(crate) inner: BufWriter<File>,
    pub(crate) app: Option<&'a AppHandle>,
    pub(crate) total_bytes: u64,
    pub(crate) bytes_written: u64,
    pub(crate) start_time: Instant,
    pub(crate) last_emit: Instant,
    pub(crate) event_name: &'static str,
    pub(crate) sync_announced: bool,
}

impl Write for ProgressWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> IoResult<usize> {
        let count = self.inner.write(buf)?;
        self.bytes_written += count as u64;

        if let Some(app) = self.app {
            emit_progress(
                app,
                self.event_name,
                self.bytes_written,
                self.total_bytes,
                &mut self.last_emit,
                &self.start_time,
            );
        }

        Ok(count)
    }

    fn flush(&mut self) -> IoResult<()> {
        if !self.sync_announced {
            self.sync_announced = true;
            if let Some(app) = self.app {
                let _ = app.emit("status-msg", "Syncing shares to disk...");
            }
        }
        self.inner.flush()?;
        self.inner.get_ref().sync_all()
    }
}

pub(crate) struct ProgressReader<'a, R> {
    pub(crate) inner: R,
    pub(crate) app: Option<&'a AppHandle>,
    pub(crate) total_bytes: u64,
    pub(crate) bytes_read: u64,
    pub(crate) start_time: Instant,
    pub(crate) last_emit: Instant,
    pub(crate) event_name: &'static str,
}

impl<R: Read> Read for ProgressReader<'_, R> {
    fn read(&mut self, buf: &mut [u8]) -> IoResult<usize> {
        let count = self.inner.read(buf)?;

        if count > 0 {
            self.bytes_read += count as u64;

            if let Some(app) = self.app {
                emit_progress(
                    app,
                    self.event_name,
                    self.bytes_read,
                    self.total_bytes,
                    &mut self.last_emit,
                    &self.start_time,
                );
            }
        }

        Ok(count)
    }
}

pub(crate) fn emit_progress(
    app: &AppHandle,
    event: &str,
    current: u64,
    total: u64,
    last_emit: &mut Instant,
    start_time: &Instant,
) {
    if last_emit.elapsed().as_millis() >= 50 {
        let elapsed = start_time.elapsed().as_secs_f64();

        let speed = if elapsed > 0.0 {
            current as f64 / elapsed
        } else {
            0.0
        };

        let eta = if speed > 0.0 && total > current {
            (total - current) as f64 / speed
        } else {
            0.0
        };

        let percent = if total > 0 {
            ((current as f64 / total as f64) * 100.0).min(99.0)
        } else {
            0.0
        };

        let _ = app.emit(
            event,
            ProgressPayload {
                percent,
                eta_seconds: eta,
            },
        );

        *last_emit = Instant::now();
    }
}

#[tauri::command]
pub(crate) fn cancel_operation(state: State<'_, OperationControl>) -> Result<bool, String> {
    state.request_cancel()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn operation_control_prevents_concurrent_runs_and_releases_on_drop() {
        let control = OperationControl::default();
        assert!(!control.request_cancel().unwrap());
        assert_eq!(control.request_cancel_for_close(), CloseAction::AllowClose);

        let lease = control.begin().unwrap();
        assert!(control.begin().is_err());

        assert!(control.request_cancel().unwrap());
        assert!(lease.is_cancelled());

        drop(lease);

        let next_lease = control.begin().unwrap();
        assert!(!next_lease.is_cancelled());
    }

    #[test]
    fn close_guard_signals_cancel_and_wakes_when_lease_drops() {
        let control = OperationControl::default();
        let lease = control.begin().unwrap();

        assert_eq!(
            control.request_cancel_for_close(),
            CloseAction::WaitAndDestroy
        );
        assert!(lease.is_cancelled());
        assert_eq!(
            control.request_cancel_for_close(),
            CloseAction::AlreadyClosing
        );
        assert!(control.begin().is_err());

        let waiter = control.clone();
        let handle = std::thread::spawn(move || waiter.wait_until_idle(Duration::from_secs(2)));

        drop(lease);
        assert!(handle.join().unwrap());
    }
}
