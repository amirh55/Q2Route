//! DNS: the proxy resolver address, names always resolved directly, the
//! DoH/DoT block and a cache flush.

use std::net::SocketAddr;

use eframe::egui;
use q2route_core::config::DnsSettings;
use q2route_core::ipc::{Request, Response, StateSnapshot};
use tokio::sync::oneshot;

use crate::client::Client;
use crate::theme::{self, widgets, ButtonKind};
use crate::views::domain_test::DomainTestView;
use crate::views::groups::{join_entries, split_entries};

/// True when `s` is a usable `ip:port` resolver address.
pub fn resolver_ok(s: &str) -> bool {
    s.trim().parse::<SocketAddr>().is_ok()
}

/// What the page does, shown above the fields.
pub const EXPLANATION: &str = "Names that match a Direct group (e.g. *.ir) are resolved by your \
     normal DNS server. Every other name is resolved through the proxy at the address below, so \
     your internet provider doesn't see it.";

/// Hint under the "Names always resolved directly" field, listing the
/// proxy servers the service detected.
pub fn direct_names_hint(detected: &[String]) -> String {
    let list = if detected.is_empty() {
        "none".to_string()
    } else {
        detected.join(", ")
    };
    format!(
        "Your VPN server's address goes here if it isn't detected automatically, \
         and so can a subscription's host if updating the subscription fails. \
         Detected automatically from v2rayN/xray: {list}"
    )
}

/// Editable copy of the DNS settings.
#[derive(Clone, Default)]
struct Form {
    proxy_resolver: String,
    /// One name per line (commas also split).
    direct_names: String,
}

impl Form {
    fn from_settings(d: &DnsSettings) -> Form {
        Form {
            proxy_resolver: d.proxy_resolver.clone(),
            direct_names: join_entries(&d.direct_names),
        }
    }

    fn to_settings(&self, base: &DnsSettings) -> DnsSettings {
        DnsSettings {
            proxy_resolver: self.proxy_resolver.trim().to_string(),
            direct_names: split_entries(&self.direct_names),
            ..base.clone()
        }
    }
}

enum Pending {
    Idle,
    Waiting(oneshot::Receiver<Response>, &'static str),
    Done(Result<&'static str, String>),
}

pub struct DnsView {
    /// `None` until the first snapshot arrives.
    form: Option<Form>,
    pending: Pending,
    domain_test: DomainTestView,
}

impl Default for DnsView {
    fn default() -> Self {
        DnsView {
            form: None,
            pending: Pending::Idle,
            domain_test: DomainTestView::default(),
        }
    }
}

impl DnsView {
    fn send(&mut self, client: &Client, r: Request, ok: &'static str) {
        self.pending = Pending::Waiting(client.send(r), ok);
    }

    fn poll(&mut self) {
        if let Pending::Waiting(rx, ok) = &mut self.pending {
            let ok = *ok;
            self.pending = match rx.try_recv() {
                Ok(Response::Error(e)) => Pending::Done(Err(e)),
                Ok(_) => Pending::Done(Ok(ok)),
                Err(oneshot::error::TryRecvError::Closed) => {
                    Pending::Done(Err("disconnected".into()))
                }
                Err(oneshot::error::TryRecvError::Empty) => return,
            };
        }
    }

    pub fn show(&mut self, ui: &mut egui::Ui, snap: Option<&StateSnapshot>, client: &Client) {
        let Some(s) = snap else { return };
        self.poll();
        let current = &s.config.settings.dns;
        let form = self
            .form
            .get_or_insert_with(|| Form::from_settings(current));
        widgets::header(ui, "DNS", EXPLANATION);
        ui.add_space(theme::SM);
        let domain_test = &mut self.domain_test;
        widgets::card(ui, |ui| domain_test.show(ui, s, client));
        ui.add_space(theme::SM);
        let busy = matches!(self.pending, Pending::Waiting(..));
        widgets::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.label("Proxy resolver");
                ui.add(
                    egui::TextEdit::singleline(&mut form.proxy_resolver)
                        .desired_width(theme::XL * 7.5)
                        .hint_text("1.1.1.1:53"),
                );
            });
            let ok = resolver_ok(&form.proxy_resolver);
            if !ok {
                ui.colored_label(theme::palette(ui).error, "Use ip:port, e.g. 1.1.1.1:53");
            }
            ui.add_space(theme::SM);
            ui.label("Names always resolved directly");
            ui.add(
                egui::TextEdit::multiline(&mut form.direct_names)
                    .desired_rows(2)
                    .desired_width(f32::INFINITY)
                    .hint_text("vpn.example.com"),
            );
            ui.weak(direct_names_hint(&s.proxy_servers));
        });
        let save = ui
            .add_enabled_ui(resolver_ok(&form.proxy_resolver) && !busy, |ui| {
                widgets::button(ui, "Save", ButtonKind::Primary)
            })
            .inner
            .clicked();
        ui.add_space(theme::SM);
        let mut block = current.block_doh;
        let block_clicked = ui
            .add_enabled_ui(!busy, |ui| {
                widgets::toggle_row(ui, &mut block, "Block DoH/DoT for proxied apps", "")
            })
            .inner
            .changed();
        let flush = ui
            .add_enabled_ui(!busy, |ui| {
                widgets::button(ui, "Flush DNS cache", ButtonKind::Secondary)
            })
            .inner
            .clicked();
        if busy {
            // A pending result is never replaced by another request.
        } else if save {
            let d = form.to_settings(current);
            self.send(client, Request::SetDns(d), "Saved");
        } else if block_clicked {
            let d = DnsSettings {
                block_doh: block,
                ..current.clone()
            };
            self.send(client, Request::SetDns(d), "Saved");
        } else if flush {
            self.send(client, Request::FlushDns, "DNS cache flushed");
        }
        match &self.pending {
            Pending::Idle => {}
            Pending::Waiting(..) => {
                ui.spinner();
            }
            Pending::Done(Ok(t)) => {
                ui.colored_label(theme::palette(ui).direct, *t);
            }
            Pending::Done(Err(e)) => {
                ui.colored_label(theme::palette(ui).error, e);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolver_ok_cases() {
        assert!(resolver_ok("1.1.1.1:53"));
        assert!(resolver_ok(" 9.9.9.9:53 "));
        assert!(resolver_ok("[2606:4700::1111]:53"));
        assert!(!resolver_ok("1.1.1.1"));
        assert!(!resolver_ok("dns.google:53"));
        assert!(!resolver_ok("1.1.1.1:99999"));
        assert!(!resolver_ok(""));
    }

    #[test]
    fn form_roundtrip_direct_names() {
        let base = DnsSettings {
            direct_names: vec!["vpn.example.com".into(), "*.cdn.example.org".into()],
            ..DnsSettings::default()
        };
        let mut f = Form::from_settings(&base);
        assert_eq!(f.direct_names, "vpn.example.com\n*.cdn.example.org");
        assert_eq!(f.to_settings(&base), base);
        f.direct_names = " a.example.com, b.example.com\n\n".into();
        f.proxy_resolver = " 9.9.9.9:53 ".into();
        let d = f.to_settings(&base);
        assert_eq!(d.direct_names, ["a.example.com", "b.example.com"]);
        assert_eq!(d.proxy_resolver, "9.9.9.9:53");
        assert_eq!(d.block_doh, base.block_doh);
    }

    #[test]
    fn hint_lists_detected_servers() {
        assert_eq!(
            direct_names_hint(&[]),
            "Your VPN server's address goes here if it isn't detected automatically, \
             and so can a subscription's host if updating the subscription fails. \
             Detected automatically from v2rayN/xray: none"
        );
        assert_eq!(
            direct_names_hint(&["a.example.com".into(), "b.example.com".into()]),
            "Your VPN server's address goes here if it isn't detected automatically, \
             and so can a subscription's host if updating the subscription fails. \
             Detected automatically from v2rayN/xray: a.example.com, b.example.com"
        );
        assert!(!direct_names_hint(&[]).contains("  "));
    }

    #[test]
    fn explanation_text_exact() {
        assert_eq!(
            EXPLANATION,
            "Names that match a Direct group (e.g. *.ir) are resolved by your normal DNS \
             server. Every other name is resolved through the proxy at the address below, \
             so your internet provider doesn't see it."
        );
        assert!(!EXPLANATION.contains("  "));
    }
}
