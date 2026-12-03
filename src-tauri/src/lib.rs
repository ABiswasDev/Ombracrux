mod cmd_restore;
mod cmd_split;
mod state;

use std::time::Duration;
use tauri::{Emitter, Manager, WindowEvent};

use state::{CloseAction, OperationControl};

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(OperationControl::default())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let control = window.state::<OperationControl>();
                match control.request_cancel_for_close() {
                    CloseAction::AllowClose => {}
                    CloseAction::AlreadyClosing => {
                        api.prevent_close();
                    }
                    CloseAction::WaitAndDestroy => {
                        api.prevent_close();
                        let _ = window.emit(
                            "status-msg",
                            "Cancelling operation and cleaning up temporary files before closing...",
                        );
                        let wait_control: OperationControl = control.inner().clone();
                        let win = window.clone();
                        std::thread::spawn(move || {
                            wait_control.wait_until_idle(Duration::from_secs(5));
                            let _ = win.destroy();
                        });
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            state::cancel_operation,
            cmd_restore::scan_hygiene,
            cmd_restore::clean_hygiene,
            cmd_split::preview_split,
            cmd_split::check_output_space,
            cmd_restore::inspect_shares,
            cmd_split::split_action,
            cmd_restore::verify_action,
            cmd_restore::restore_action
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
