use semantic_input::{KeyCode, KeyEvent, KeyState, Modifiers};

#[test]
fn modifiers_are_composable_without_platform_keycodes() {
    let modifiers = Modifiers::empty()
        .with(Modifiers::SHIFT)
        .with(Modifiers::ALT);
    assert!(modifiers.contains(Modifiers::SHIFT));
    assert!(modifiers.contains(Modifiers::ALT));
    assert!(!modifiers.contains(Modifiers::CONTROL));
}

#[test]
fn contains_requires_every_requested_modifier_bit() {
    let shift_alt = Modifiers::SHIFT.with(Modifiers::ALT);
    assert!(
        !shift_alt.contains(Modifiers::SHIFT.with(Modifiers::CONTROL)),
        "a missing CONTROL bit must not satisfy contains"
    );
    assert!(
        !Modifiers::SHIFT.contains(shift_alt),
        "a superset of the actual modifiers must not satisfy contains"
    );
}

#[test]
fn semantic_key_keeps_physical_code_separate_from_state() {
    let event = KeyEvent {
        code: KeyCode::Physical(42),
        state: KeyState::Down,
        modifiers: Modifiers::CONTROL,
    };
    assert_eq!(event.code, KeyCode::Physical(42));
    assert_eq!(event.state, KeyState::Down);
    assert!(event.modifiers.contains(Modifiers::CONTROL));
}
