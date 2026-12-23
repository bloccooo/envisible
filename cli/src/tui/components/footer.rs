use ratatui::{
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Style},
    text::Span,
    widgets::Paragraph,
    Frame,
};

use crate::tui::state::{FooterState, FooterStatus};

pub struct FooterComponent;

impl FooterComponent {
    pub fn render(frame: &mut Frame, area: Rect, footer: &FooterState) {
        let hint_color = if footer.hint_is_warning {
            Color::Yellow
        } else {
            Color::DarkGray
        };
        let (status_text, status_color) = match &footer.status {
            FooterStatus::Idle => ("✓ saved".to_string(), Color::DarkGray),
            FooterStatus::Syncing => ("↑ syncing…".to_string(), Color::Yellow),
            FooterStatus::Ok(msg) => (msg.clone(), Color::Green),
            FooterStatus::Error(msg) => (msg.clone(), Color::Red),
        };

        // Size the status column to its text so long errors aren't cut off,
        // but always leave at least half the footer for the hint.
        let status_width = (status_text.chars().count() as u16)
            .max(12)
            .min(area.width / 2);

        let chunks = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Min(0), Constraint::Length(status_width)])
            .split(area);

        frame.render_widget(
            Paragraph::new(Span::styled(
                footer.hint.as_str(),
                Style::default().fg(hint_color),
            )),
            chunks[0],
        );
        frame.render_widget(
            Paragraph::new(Span::styled(status_text, Style::default().fg(status_color)))
                .alignment(ratatui::layout::Alignment::Right),
            chunks[1],
        );
    }
}
