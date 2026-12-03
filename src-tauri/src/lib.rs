mod cmd_restore;
mod cmd_split;
mod state;

use state::OperationControl;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .manage(OperationControl::default())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_dialog::init())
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
