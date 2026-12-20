use sigap_core::{ActionRequest, Finding};
use sigap_store::BanRecord;
use teloxide::utils::html::escape;

use crate::VERSION;

pub const MAX_MESSAGE_CHARS: usize = 3500;

pub fn clip(text: String) -> String {
    if text.chars().count() <= MAX_MESSAGE_CHARS {
        return text;
    }
    let mut out: String = text.chars().take(MAX_MESSAGE_CHARS).collect();
    out.push_str("\n… (dipotong)");
    out
}

pub fn format_finding(finding: &Finding, actions: &[ActionRequest]) -> String {
    let mut text = format!(
        "<b>{} {}</b>\n<b>Target:</b> <code>{}</code>\n<b>Detector:</b> {} · confidence {}%\n\n{}\n\n<i>{}</i>",
        finding.severity.badge(),
        escape(&finding.title),
        escape(&finding.subject.label()),
        escape(&finding.detector),
        finding.confidence,
        escape(&finding.detail),
        finding.created_at.format("%Y-%m-%d %H:%M:%S UTC")
    );

    if !actions.is_empty() {
        text.push_str("\n\n");
        for action in actions {
            let note = if action.requires_approval {
                format!(
                    "Menunggu persetujuan (s.d. {})",
                    action.expires_at.format("%H:%M UTC")
                )
            } else {
                "Dieksekusi otomatis".to_string()
            };
            text.push_str(&format!(
                "• {} — <i>{}</i>\n",
                escape(&action.kind.label()),
                escape(&note)
            ));
        }
        if actions.iter().any(|a| a.dry_run) {
            text.push_str("\n🧪 <b>DRY-RUN:</b> aksi hanya disimulasikan.");
        }
    }

    clip(text)
}

pub fn format_bans(bans: &[BanRecord]) -> String {
    if bans.is_empty() {
        return "Tidak ada blokir aktif.".into();
    }
    let mut text = format!("<b>🚫 {} blokir aktif</b>\n\n", bans.len());
    for ban in bans.iter().take(50) {
        let expiry = match ban.expires_at {
            Some(ts) => ts.format("%Y-%m-%d %H:%M UTC").to_string(),
            None => "permanen".into(),
        };
        let simulated = if ban.simulated {
            " · 🧪 simulasi"
        } else {
            ""
        };
        text.push_str(&format!(
            "<code>{}</code> — {}{} · {}\n",
            ban.ip,
            escape(&expiry),
            simulated,
            escape(&ban.reason)
        ));
    }
    clip(text)
}

pub fn format_help() -> String {
    format!(
        "🛡️ <b>Sigap v{VERSION}</b> — host defense agent\n\n\
<b>Monitoring</b>\n\
/status — ringkasan agent\n\
/alerts [n] — temuan terbaru\n\
/bans — blokir aktif\n\
/audit [n] — audit trail\n\
/pending — aksi menunggu persetujuan\n\
/verify — verifikasi rantai audit\n\n\
<b>Integritas & proses</b>\n\
/fim [status|rescan] — file integrity monitoring\n\
/baseline — ambil baseline baru\n\
/canary — buat file umpan\n\
/procs [n] — proses teratas (RSS)\n\
/freeze &lt;pid&gt; — bekukan proses (SIGSTOP)\n\
/thaw &lt;pid&gt; — lanjutkan proses\n\
/kill &lt;pid&gt; — hentikan proses\n\
/vault [n] — isi vault\n\
/restore &lt;path&gt; [sha] — pulihkan dari vault\n\n\
<b>Analisis</b>\n\
/replay [hari] [ambang] [jendela] — simulasi auth historis\n\
/whatif max_failures=8 window=120 days=7\n\n\
<b>Aksi jaringan</b>\n\
/ban &lt;ip&gt; [detik] — blokir manual\n\
/unban &lt;ip&gt; — buka blokir\n\
/allow &lt;ip|cidr&gt; [catatan] — whitelist\n\
/pause — hentikan aksi destruktif\n\
/resume — lanjutkan aksi\n\n\
<b>Kebijakan</b>\n\
/mode [alert_only|confirm|tiered|auto]\n\
/dryrun [on|off]\n\
/fw — backend firewall\n\n\
<b>Lain</b>\n\
/id — tampilkan user/chat id\n\
/help — bantuan\n\n\
<i>Fase 3: network, feed, hardening. Fase 4: incident, export, Windows.</i>"
    )
}
