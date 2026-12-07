#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use gpui::{
    App, Application, Context, IntoElement, Render, Window, WindowOptions, div, prelude::*,
};

struct EmptyView;

impl Render for EmptyView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        div()
    }
}

fn main() {
    Application::new().run(|cx: &mut App| {
        if let Err(_error) = cx.open_window(WindowOptions::default(), |_window, cx| {
            cx.new(|_| EmptyView)
        }) {
            eprintln!("failed to open PeerBay window");
            cx.quit();
        }
    });
}
