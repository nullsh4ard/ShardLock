#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    shardlock_desktop_lib::run();
}
