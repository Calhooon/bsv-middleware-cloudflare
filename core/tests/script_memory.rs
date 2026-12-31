//! The memory a script's run is allowed by default, on this target. The same
//! checks run on wasm32 in `tests/workerd`.

#![cfg(feature = "conformance")]

#[path = "support/script_memory.rs"]
mod script_memory;

#[tokio::test]
async fn the_default_memory_of_a_scripts_run() {
    let checks = script_memory::checks().await;
    assert_eq!(checks.len(), 22);
    for check in &checks {
        assert!(check.holds, "{}: {}", check.name, check.detail);
    }
}
