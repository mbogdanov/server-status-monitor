"""
DEPRECATED: Legacy CustomTkinter GUI Dashboard for Server Status Monitor.

This module is deprecated and superseded by the consolidated pywebview desktop
wrapper (`desktop_app.py`) rendering `web_index.html`. Retained only for
backward compatibility; new UI features and fixes should target `web_index.html`.
"""

from datetime import datetime
import json
import os
import queue
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox
from typing import Any, Callable, Dict, List, Optional, Tuple
import warnings
import webbrowser
import customtkinter as ctk

warnings.warn(
    "gui.py is deprecated and superseded by desktop_app.py + web_index.html.",
    DeprecationWarning,
    stacklevel=2,
)

from config import ConfigManager
from monitor_engine import MonitorEngine, MonitorResult
from notifier import Incident, Notifier
from remote_ops import RemoteOps
from resource_inspector_dialog import ResourceBreakdownDialog


class ImpactConfirmationDialog(ctk.CTkToplevel):
    """
    Dedicated modal dialog that explicitly details every affected and unaffected service,
    expected downtime, and sentinel safeguards before allowing a reboot or restart.
    """

    def __init__(
        self,
        parent,
        title: str,
        header_text: str,
        header_color: str,
        downtime_text: str,
        affected_items: List[Tuple[str, str]],
        safe_items: List[Tuple[str, str]],
        sentinel_info: List[str],
        action_btn_text: str,
        action_btn_color: str,
        on_confirm: Callable,
    ):
        super().__init__(parent)
        self.title(title)
        self.geometry("680x640")
        self.minsize(600, 520)
        self.configure(fg_color="#0f172a")

        self.on_confirm = on_confirm
        self.transient(parent)
        self.grab_set()
        self.attributes("-topmost", True)

        try:
            self.update_idletasks()
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            px = parent.winfo_rootx() + (pw - 680) // 2
            py = parent.winfo_rooty() + (ph - 640) // 2
            self.geometry(f"+{max(20, px)}+{max(20, py)}")
        except Exception:
            pass

        # Top Header Banner
        header_frame = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        header_frame.pack(fill="x", padx=16, pady=(16, 8))

        ctk.CTkLabel(
            header_frame,
            text=header_text,
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color=header_color,
        ).pack(anchor="w", padx=16, pady=(14, 4))

        ctk.CTkLabel(
            header_frame,
            text="Review all operational ramifications and downtime expectations before proceeding.",
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
        ).pack(anchor="w", padx=16, pady=(0, 10))

        downtime_badge = ctk.CTkLabel(
            header_frame,
            text=f"⏱️ {downtime_text}",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#ffffff",
            fg_color="#0369a1",
            corner_radius=6,
            padx=12,
            pady=4,
        )
        downtime_badge.pack(anchor="w", padx=16, pady=(0, 14))

        # Scrollable Content Body
        scroll_body = ctk.CTkScrollableFrame(self, fg_color="transparent")
        scroll_body.pack(fill="both", expand=True, padx=14, pady=4)

        # 1. Affected Section (Red Card)
        card_affected = ctk.CTkFrame(scroll_body, fg_color="#1e293b", corner_radius=8)
        card_affected.pack(fill="x", pady=6)

        ctk.CTkLabel(
            card_affected,
            text="🔴 WHAT WILL BE DISRUPTED & DISCONNECTED:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#f87171",
        ).pack(anchor="w", padx=14, pady=(10, 6))

        for item_title, item_desc in affected_items:
            row = ctk.CTkFrame(card_affected, fg_color="#0f172a", corner_radius=6)
            row.pack(fill="x", padx=12, pady=4)
            ctk.CTkLabel(
                row,
                text=f"• {item_title}:",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#fca5a5",
                anchor="w",
            ).pack(anchor="w", padx=10, pady=(6, 1))
            ctk.CTkLabel(
                row,
                text=f"   {item_desc}",
                font=ctk.CTkFont(size=11),
                text_color="#cbd5e1",
                justify="left",
                wraplength=580,
                anchor="w",
            ).pack(anchor="w", padx=10, pady=(0, 6))

        # 2. Safe & Unaffected Section (Green Card)
        card_safe = ctk.CTkFrame(scroll_body, fg_color="#1e293b", corner_radius=8)
        card_safe.pack(fill="x", pady=6)

        ctk.CTkLabel(
            card_safe,
            text="🟢 WHAT REMAINS SAFE & UNAFFECTED:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#4ade80",
        ).pack(anchor="w", padx=14, pady=(10, 6))

        for item_title, item_desc in safe_items:
            row = ctk.CTkFrame(card_safe, fg_color="#0f172a", corner_radius=6)
            row.pack(fill="x", padx=12, pady=4)
            ctk.CTkLabel(
                row,
                text=f"✓ {item_title}:",
                font=ctk.CTkFont(size=12, weight="bold"),
                text_color="#86efac",
                anchor="w",
            ).pack(anchor="w", padx=10, pady=(6, 1))
            ctk.CTkLabel(
                row,
                text=f"   {item_desc}",
                font=ctk.CTkFont(size=11),
                text_color="#cbd5e1",
                justify="left",
                wraplength=580,
                anchor="w",
            ).pack(anchor="w", padx=10, pady=(0, 6))

        # 3. Sentinel Behavior Section
        card_sentinel = ctk.CTkFrame(scroll_body, fg_color="#1e293b", corner_radius=8)
        card_sentinel.pack(fill="x", pady=6)

        ctk.CTkLabel(
            card_sentinel,
            text="🛡️ SENTINEL MONITOR RECOVERY SAFEGUARDS:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
        ).pack(anchor="w", padx=14, pady=(10, 4))

        for sent_line in sentinel_info:
            ctk.CTkLabel(
                card_sentinel,
                text=f"• {sent_line}",
                font=ctk.CTkFont(size=11),
                text_color="#94a3b8",
                anchor="w",
            ).pack(anchor="w", padx=16, pady=2)

        # Bottom Button Bar
        btn_bar = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        btn_bar.pack(fill="x", padx=16, pady=(6, 14))

        btn_cancel = ctk.CTkButton(
            btn_bar,
            text="✖ Cancel / Abort",
            width=130,
            height=36,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(weight="bold"),
            command=self.destroy,
        )
        btn_cancel.pack(side="left", padx=14, pady=10)

        btn_action = ctk.CTkButton(
            btn_bar,
            text=action_btn_text,
            width=220,
            height=36,
            fg_color=action_btn_color,
            hover_color="#991b1b" if "Reboot" in action_btn_text else "#0369a1",
            font=ctk.CTkFont(weight="bold"),
            command=self._handle_confirm,
        )
        btn_action.pack(side="right", padx=14, pady=10)

    def _handle_confirm(self):
        self.destroy()
        if self.on_confirm:
            self.on_confirm()


class IpThreatInspectorDialog(ctk.CTkToplevel):
    """
    Dedicated modal window providing deep IP intelligence, entity classification
    (Datacenter/Cloud VPS vs Residential Router vs VPN/Proxy), target credential breakdown,
    and real-time traceroute execution directly from the Linux VPS.
    """

    def __init__(
        self,
        parent,
        ip: str,
        remote_ops: RemoteOps,
        on_action_callback: Optional[Callable] = None,
    ):
        super().__init__(parent)
        self.ip = ip.strip()
        self.remote_ops = remote_ops
        self.on_action_callback = on_action_callback
        self.intel_data: Optional[Dict[str, Any]] = None
        self._ui_queue: queue.Queue = queue.Queue()
        self._ui_queue_after_id: Optional[str] = None
        self._is_closing: bool = False
        self._ban_in_flight: bool = False

        self.title(f"🔍 Threat Intelligence & Route Trace — {self.ip}")
        self.geometry("780x820")
        self.minsize(700, 680)
        self.configure(fg_color="#0b1120")

        self.transient(parent)
        self.grab_set()

        try:
            self.update_idletasks()
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            px = parent.winfo_rootx() + (pw - 780) // 2
            py = parent.winfo_rooty() + (ph - 820) // 2
            self.geometry(f"+{max(20, px)}+{max(20, py)}")
        except Exception:
            pass

        self._build_top_header()

        self.scroll_body = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll_body.pack(fill="both", expand=True, padx=16, pady=8)

        self.lbl_loading = ctk.CTkLabel(
            self.scroll_body,
            text="📡 Fetching deep IP intelligence & Elastic threat records...",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#38bdf8",
        )
        self.lbl_loading.pack(pady=50)

        self._build_footer()
        self._drain_ui_queue()
        self._fetch_intel_async()

    def _widget_alive(self) -> bool:
        if self._is_closing:
            return False
        try:
            return bool(self.winfo_exists())
        except Exception:
            return False

    def _enqueue_ui_callback(self, callback: Callable[[], None]) -> None:
        if not self._is_closing:
            self._ui_queue.put(callback)

    def _drain_ui_queue(self) -> None:
        if self._ui_queue_after_id is not None:
            try:
                self.after_cancel(self._ui_queue_after_id)
            except Exception:
                pass
            self._ui_queue_after_id = None
        if not self._widget_alive():
            return
        while True:
            try:
                callback = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if not self._widget_alive():
                break
            try:
                callback()
            except tk.TclError:
                pass
            except Exception:
                pass
        if self._widget_alive():
            try:
                self._ui_queue_after_id = self.after(50, self._drain_ui_queue)
            except Exception:
                pass

    def destroy(self):
        self._is_closing = True
        if self._ui_queue_after_id is not None:
            try:
                self.after_cancel(self._ui_queue_after_id)
            except Exception:
                pass
            self._ui_queue_after_id = None
        super().destroy()

    def _build_top_header(self):
        hdr = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        hdr.pack(fill="x", padx=16, pady=(16, 6))

        top_row = ctk.CTkFrame(hdr, fg_color="transparent")
        top_row.pack(fill="x", padx=16, pady=(12, 4))

        self.lbl_title_ip = ctk.CTkLabel(
            top_row,
            text=f"🎯 Target IP: {self.ip}",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#f8fafc",
        )
        self.lbl_title_ip.pack(side="left")

        self.lbl_ban_badge = ctk.CTkLabel(
            top_row,
            text="⏳ Checking Status...",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#334155",
            text_color="#94a3b8",
            corner_radius=6,
            padx=10,
            pady=3,
        )
        self.lbl_ban_badge.pack(side="right")

        self.lbl_subtitle = ctk.CTkLabel(
            hdr,
            text="Deep forensic profile, autonomous system categorization, and hop-by-hop traceroute path.",
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
        )
        self.lbl_subtitle.pack(anchor="w", padx=16, pady=(0, 10))

    def _build_footer(self):
        self.footer_bar = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        self.footer_bar.pack(fill="x", padx=16, pady=(6, 16))

        btn_close = ctk.CTkButton(
            self.footer_bar,
            text="Close",
            width=100,
            height=34,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(weight="bold"),
            command=self.destroy,
        )
        btn_close.pack(side="left", padx=14, pady=10)

        self.btn_toggle_ban = ctk.CTkButton(
            self.footer_bar,
            text="🚫 Ban on Firewall",
            width=160,
            height=34,
            fg_color="#dc2626",
            hover_color="#991b1b",
            font=ctk.CTkFont(weight="bold"),
            command=self._handle_ban_toggle,
        )
        self.btn_toggle_ban.pack(side="right", padx=14, pady=10)

    def _fetch_intel_async(self):
        def _worker():
            info = self.remote_ops.get_ip_info(self.ip)
            self._enqueue_ui_callback(lambda data=info: self._render_intel(data))
        threading.Thread(target=_worker, daemon=True).start()

    def _render_intel(self, info: Optional[Dict[str, Any]] = None):
        if not self._widget_alive():
            return
        if info is not None:
            self.intel_data = info
        if hasattr(self, "lbl_loading"):
            try:
                if self.lbl_loading.winfo_exists():
                    self.lbl_loading.destroy()
            except Exception:
                pass
        if not self.intel_data:
            ctk.CTkLabel(
                self.scroll_body,
                text=f"⚠️ Failed to retrieve intelligence for {self.ip}.",
                font=ctk.CTkFont(size=14, weight="bold"),
                text_color="#ef4444",
            ).pack(pady=40)
            return

        d = self.intel_data
        is_banned = d.get("is_banned", False)

        # Update top badge & toggle button
        if is_banned:
            self.lbl_ban_badge.configure(
                text="🚫 BANNED ON FIREWALL",
                fg_color="#7f1d1d",
                text_color="#fca5a5",
            )
            self.btn_toggle_ban.configure(
                text="✅ Unban IP",
                fg_color="#059669",
                hover_color="#047857",
            )
        else:
            self.lbl_ban_badge.configure(
                text="🟢 NOT BANNED (ALLOWED)",
                fg_color="#064e3b",
                text_color="#6ee7b7",
            )
            self.btn_toggle_ban.configure(
                text="🚫 Ban IP Now",
                fg_color="#dc2626",
                hover_color="#991b1b",
            )

        # 1. Classification Banner Card
        banner = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=10)
        banner.pack(fill="x", pady=(0, 10))

        entity_str = d.get("entity_type", "🏢 Data Center / Cloud Hosting (Bot / Scraper Infrastructure)")
        ctk.CTkLabel(
            banner,
            text="📡 Entity Classification & Infrastructure Type",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#94a3b8",
        ).pack(anchor="w", padx=16, pady=(10, 2))

        lbl_entity = ctk.CTkLabel(
            banner,
            text=entity_str,
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#38bdf8" if "Residential" in entity_str else "#f87171",
        )
        lbl_entity.pack(anchor="w", padx=16, pady=(0, 10))

        # 2. Network Identity & Geo Location Card
        card_net = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=10)
        card_net.pack(fill="x", pady=6)

        ctk.CTkLabel(
            card_net,
            text="🌐 Network Identity & Origin",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
        ).pack(anchor="w", padx=16, pady=(12, 6))

        grid = ctk.CTkFrame(card_net, fg_color="transparent")
        grid.pack(fill="x", padx=16, pady=(0, 12))
        grid.grid_columnconfigure(0, weight=1)
        grid.grid_columnconfigure(1, weight=1)

        items_left = [
            ("ISP / Carrier:", d.get("isp", "Unknown")),
            ("Organization:", d.get("org", "Unknown")),
            ("Autonomous System:", d.get("as", "Unknown")),
        ]
        items_right = [
            ("Geographic Location:", f"{d.get('city', 'Unknown')}, {d.get('region', 'Unknown')}, {d.get('country', 'Unknown')} ({d.get('country_code', 'UN')})"),
            ("Reverse DNS:", d.get("reverse_dns", "None")),
            ("Datacenter / Hosting IP:", "Yes (Cloud VPS)" if d.get("hosting") else "No"),
        ]

        for row_idx, (k, v) in enumerate(items_left):
            f = ctk.CTkFrame(grid, fg_color="#0f172a", corner_radius=6)
            f.grid(row=row_idx, column=0, sticky="ew", padx=(0, 4), pady=3)
            ctk.CTkLabel(f, text=k, font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(anchor="w", padx=8, pady=(4, 0))
            ctk.CTkLabel(f, text=v, font=ctk.CTkFont(size=12, weight="bold"), text_color="#f8fafc", wraplength=300, justify="left").pack(anchor="w", padx=8, pady=(0, 4))

        for row_idx, (k, v) in enumerate(items_right):
            f = ctk.CTkFrame(grid, fg_color="#0f172a", corner_radius=6)
            f.grid(row=row_idx, column=1, sticky="ew", padx=(4, 0), pady=3)
            ctk.CTkLabel(f, text=k, font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(anchor="w", padx=8, pady=(4, 0))
            ctk.CTkLabel(f, text=v, font=ctk.CTkFont(size=12, weight="bold"), text_color="#f8fafc", wraplength=300, justify="left").pack(anchor="w", padx=8, pady=(0, 4))

        # 3. Elastic Threat History & Attack Vectors Card
        card_atk = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=10)
        card_atk.pack(fill="x", pady=6)

        ctk.CTkLabel(
            card_atk,
            text="🛡️ Attack History & Targeted Credentials (Elasticsearch)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#fb923c",
        ).pack(anchor="w", padx=16, pady=(12, 6))

        row_stats = ctk.CTkFrame(card_atk, fg_color="transparent")
        row_stats.pack(fill="x", padx=16, pady=(0, 6))

        total_hits = d.get("total_attacks", 0)
        fs = d.get("first_seen", "Unknown")
        ls = d.get("last_seen", "Unknown")

        ctk.CTkLabel(
            row_stats,
            text=f"Total Attacks: {total_hits:,}",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#ffffff",
            fg_color="#7f1d1d" if total_hits > 50 else "#b45309",
            corner_radius=6,
            padx=10,
            pady=3,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkLabel(
            row_stats,
            text=f"First: {fs}  •  Last: {ls}",
            font=ctk.CTkFont(size=11),
            text_color="#94a3b8",
        ).pack(side="left")

        # Targets & Types breakdown
        targets = d.get("targets", [])
        if targets:
            ctk.CTkLabel(
                card_atk,
                text="Targeted Usernames & Attack Endpoints:",
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color="#cbd5e1",
            ).pack(anchor="w", padx=16, pady=(4, 2))

            frame_targets = ctk.CTkFrame(card_atk, fg_color="#0f172a", corner_radius=6)
            frame_targets.pack(fill="x", padx=16, pady=(0, 10))

            t_pills = []
            for t in targets[:12]:
                name = t.get("target", "").replace("SSH: user ", "")
                cnt = t.get("count", 0)
                t_pills.append(f"{name} ({cnt:,})")
            targets_text = "   •   ".join(t_pills)
            ctk.CTkLabel(
                frame_targets,
                text=targets_text,
                font=ctk.CTkFont(size=11),
                text_color="#cbd5e1",
                wraplength=660,
                justify="left",
            ).pack(anchor="w", padx=10, pady=8)

        # 4. Traceroute Card
        card_trace = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=10)
        card_trace.pack(fill="x", pady=6)

        trace_top = ctk.CTkFrame(card_trace, fg_color="transparent")
        trace_top.pack(fill="x", padx=16, pady=(12, 6))

        ctk.CTkLabel(
            trace_top,
            text="🛣️ Real-Time Route Trace (Linux VPS -> Attacker IP)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#c084fc",
        ).pack(side="left")

        self.btn_run_trace = ctk.CTkButton(
            trace_top,
            text="▶ Run Traceroute",
            width=130,
            height=28,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold", size=12),
            command=self._execute_traceroute_async,
        )
        self.btn_run_trace.pack(side="right")

        self.lbl_trace_status = ctk.CTkLabel(
            card_trace,
            text="Click 'Run Traceroute' to query physical routers, autonomous systems, and latencies from your server.",
            font=ctk.CTkFont(size=11),
            text_color="#94a3b8",
        )
        self.lbl_trace_status.pack(anchor="w", padx=16, pady=(0, 6))

        self.txt_traceroute = ctk.CTkTextbox(
            card_trace,
            height=180,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#0f172a",
            text_color="#e2e8f0",
            wrap="none",
        )
        self.txt_traceroute.pack(fill="both", expand=True, padx=16, pady=(0, 12))

        # Auto-run traceroute immediately when modal opens
        self._execute_traceroute_async()

    def _execute_traceroute_async(self):
        if not self._widget_alive():
            return
        self.btn_run_trace.configure(state="disabled")
        self.lbl_trace_status.configure(
            text="⏳ Probing hops from Linux VPS in Germany (up to 16 hops)...",
            text_color="#38bdf8",
        )
        self.txt_traceroute.delete("1.0", "end")
        self.txt_traceroute.insert("end", f"Starting traceroute to {self.ip}...\nPlease wait...\n")

        def _worker():
            ok, out = self.remote_ops.traceroute_ip(self.ip)
            def _update_ui():
                if not self._widget_alive():
                    return
                self.btn_run_trace.configure(state="normal")
                self.lbl_trace_status.configure(
                    text="✅ Route trace complete.",
                    text_color="#4ade80",
                )
                self.txt_traceroute.delete("1.0", "end")
                self.txt_traceroute.insert("end", out)
            self._enqueue_ui_callback(_update_ui)

        threading.Thread(target=_worker, daemon=True).start()

    def _handle_ban_toggle(self):
        if not self._widget_alive() or not self.intel_data or self._ban_in_flight:
            return
        is_banned = bool(self.intel_data.get("is_banned", False))

        if is_banned:
            confirmed = messagebox.askyesno(
                "Unban IP", f"Unban {self.ip} from the Fail2Ban firewall?"
            )
        else:
            confirmed = messagebox.askyesno(
                "Ban IP", f"Ban {self.ip} immediately on Fail2Ban firewall?"
            )

        if not confirmed or not self._widget_alive():
            return

        self._ban_in_flight = True
        self.btn_toggle_ban.configure(
            state="disabled",
            text="⏳ Unbanning..." if is_banned else "⏳ Banning...",
        )

        def _worker():
            try:
                if is_banned:
                    ok, msg = self.remote_ops.unban_attacker_ip(self.ip)
                else:
                    ok, msg = self.remote_ops.ban_attacker_ip(self.ip)
            except Exception as exc:
                ok, msg = False, str(exc)

            def _on_complete():
                self._ban_in_flight = False
                if not self._widget_alive():
                    return
                if ok:
                    new_banned_state = not is_banned
                    if self.intel_data is not None:
                        self.intel_data["is_banned"] = new_banned_state
                    if new_banned_state:
                        self.lbl_ban_badge.configure(
                            text="🚫 BANNED ON FIREWALL",
                            fg_color="#7f1d1d",
                            text_color="#fca5a5",
                        )
                        self.btn_toggle_ban.configure(
                            state="normal",
                            text="✅ Unban IP",
                            fg_color="#059669",
                            hover_color="#047857",
                        )
                    else:
                        self.lbl_ban_badge.configure(
                            text="🟢 NOT BANNED (ALLOWED)",
                            fg_color="#064e3b",
                            text_color="#6ee7b7",
                        )
                        self.btn_toggle_ban.configure(
                            state="normal",
                            text="🚫 Ban IP Now",
                            fg_color="#dc2626",
                            hover_color="#991b1b",
                        )
                    if self.on_action_callback:
                        self.on_action_callback()
                else:
                    if is_banned:
                        self.btn_toggle_ban.configure(
                            state="normal",
                            text="✅ Unban IP",
                            fg_color="#059669",
                            hover_color="#047857",
                        )
                        messagebox.showerror("Unban Error", msg)
                    else:
                        self.btn_toggle_ban.configure(
                            state="normal",
                            text="🚫 Ban IP Now",
                            fg_color="#dc2626",
                            hover_color="#991b1b",
                        )
                        messagebox.showerror("Ban Error", msg)

            self._enqueue_ui_callback(_on_complete)

        threading.Thread(target=_worker, daemon=True).start()


class ServerMonitorGUI(ctk.CTk):

    def __init__(
        self,
        config_manager: ConfigManager,
        monitor_engine: MonitorEngine,
        notifier: Notifier,
        remote_ops: Optional[RemoteOps] = None,
        on_exit_callback: Optional[Callable] = None,
        on_toggle_autostart: Optional[Callable[[bool], None]] = None,
    ):
        super().__init__()

        self.config_manager = config_manager
        self.monitor_engine = monitor_engine
        self.notifier = notifier
        self.remote_ops = remote_ops or RemoteOps()
        self.on_exit_callback = on_exit_callback
        self.on_toggle_autostart = on_toggle_autostart

        # Configure appearance
        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title("Server Status Monitor & Control Center - Linux VPS")
        self.geometry("1020x800")
        self.minsize(920, 680)

        # Set window icon
        icon_path = os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "app_icon.ico"
        )
        if os.path.exists(icon_path):
            try:
                self.iconbitmap(icon_path)
            except Exception:
                pass

        # Intercept window close
        self.protocol("WM_DELETE_WINDOW", self._on_close_requested)

        # State storage
        self.service_cards: Dict[str, Dict[str, Any]] = {}
        self.current_results: List[MonitorResult] = []
        self.threat_intel_cache: Dict[str, Any] = {}

        # Coordinator, thread-safe UI queue, in-flight guards, form guards, and list snapshots
        self._is_closing: bool = False
        self._is_destroyed: bool = False
        self._polling_after_id: Optional[str] = None
        self._ui_queue_after_id: Optional[str] = None
        self._countdown_after_id: Optional[str] = None
        self._polling_tick_count: int = 0
        self._ui_queue: queue.Queue = queue.Queue()
        self._inflight_lock = threading.Lock()
        self._in_flight_lock = self._inflight_lock
        self._inflight_endpoints: set = set()
        self._telemetry_in_flight: bool = False
        self._threat_intel_in_flight: bool = False
        self._integrity_in_flight: bool = False
        self._alert_config_in_flight: bool = False
        self._registrations_in_flight: bool = False
        self._list_snapshots: Dict[str, str] = {}
        self._alert_email_dirty: bool = False
        self._alert_auto_shutdown_dirty: bool = False
        self._last_applied_alert_email: Optional[str] = None
        self._last_applied_auto_shutdown: Optional[bool] = None

        # Build UI layout
        self._build_header()
        self._build_tabs()
        self._build_footer()

        # Connect callbacks
        self.monitor_engine.add_update_listener(self._on_engine_update_threadsafe)
        self.notifier.add_listener(self._on_incident_logged_threadsafe)

        # Start main-thread UI queue drain, countdown timer, and unified polling coordinator
        self._drain_ui_queue()
        self._update_countdown_label()
        self._schedule_telemetry_polling()

    _ENDPOINT_IN_FLIGHT_ATTRS: Dict[str, str] = {
        "telemetry": "_telemetry_in_flight",
        "threat_intel": "_threat_intel_in_flight",
        "integrity": "_integrity_in_flight",
        "alert_config": "_alert_config_in_flight",
        "registrations": "_registrations_in_flight",
    }

    def _widget_alive(self) -> bool:
        if getattr(self, "_is_closing", False) or getattr(self, "_is_destroyed", False):
            return False
        if not hasattr(self, "winfo_exists"):
            return True
        try:
            return bool(self.winfo_exists())
        except Exception:
            return False

    def _dispatch_to_ui(self, callback: Callable) -> None:
        if getattr(self, "_is_closing", False) or getattr(self, "_is_destroyed", False):
            return
        try:
            self.after(0, callback)
        except tk.TclError:
            pass

    def _enqueue_ui_callback(self, callback: Callable[[], None]) -> None:
        if getattr(self, "_is_closing", False) or getattr(self, "_is_destroyed", False):
            return
        ui_queue = getattr(self, "_ui_queue", None)
        if ui_queue is not None:
            ui_queue.put(callback)
        else:
            self._dispatch_to_ui(callback)

    def _drain_ui_queue(self) -> None:
        self._cancel_timer_handle("_ui_queue_after_id")
        if not self._widget_alive():
            return
        while True:
            try:
                callback = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            if not self._widget_alive():
                break
            try:
                callback()
            except tk.TclError:
                pass
            except Exception:
                pass
        if self._widget_alive():
            try:
                self._ui_queue_after_id = self.after(50, self._drain_ui_queue)
            except Exception:
                pass

    def _get_inflight_lock(self) -> threading.Lock:
        lock = getattr(self, "_inflight_lock", None) or getattr(self, "_in_flight_lock", None)
        if lock is None:
            lock = threading.Lock()
            self._inflight_lock = lock
            self._in_flight_lock = lock
        return lock

    def _try_acquire_in_flight(self, attr_name: str) -> bool:
        with self._get_inflight_lock():
            if getattr(self, attr_name, False):
                return False
            setattr(self, attr_name, True)
            return True

    def _release_in_flight(self, attr_name: str) -> None:
        with self._get_inflight_lock():
            setattr(self, attr_name, False)

    def _begin_endpoint_request(self, endpoint: str) -> bool:
        if getattr(self, "_is_closing", False) or getattr(self, "_is_destroyed", False):
            return False
        attr_name = self._ENDPOINT_IN_FLIGHT_ATTRS.get(endpoint)
        with self._get_inflight_lock():
            endpoints = getattr(self, "_inflight_endpoints", None)
            if endpoints is None:
                endpoints = set()
                self._inflight_endpoints = endpoints
            if endpoint in endpoints or (attr_name and getattr(self, attr_name, False)):
                return False
            endpoints.add(endpoint)
            if attr_name:
                setattr(self, attr_name, True)
            return True

    def _end_endpoint_request(self, endpoint: str) -> None:
        attr_name = self._ENDPOINT_IN_FLIGHT_ATTRS.get(endpoint)
        with self._get_inflight_lock():
            endpoints = getattr(self, "_inflight_endpoints", None)
            if endpoints is not None:
                endpoints.discard(endpoint)
            if attr_name:
                setattr(self, attr_name, False)

    @staticmethod
    def _serialize_snapshot(payload: Any) -> str:
        return json.dumps(payload, sort_keys=True, default=str)

    @staticmethod
    def _get_scroll_yview(container: Any) -> Optional[float]:
        canvas = getattr(container, "_parent_canvas", None)
        if canvas is None:
            return None
        try:
            yview = canvas.yview()
            if yview:
                return float(yview[0])
        except Exception:
            pass
        return None

    @staticmethod
    def _restore_scroll_yview(container: Any, y_pos: Optional[float]) -> None:
        if y_pos is None:
            return
        canvas = getattr(container, "_parent_canvas", None)
        if canvas is None:
            return
        try:
            canvas.update_idletasks()
            canvas.yview_moveto(y_pos)
        except Exception:
            pass

    def _is_widget_focused(self, widget: Any) -> bool:
        try:
            focused = self.focus_get()
        except Exception:
            return False
        if focused is None:
            return False
        if focused == widget:
            return True
        for attr in ("_entry", "_canvas", "_text_label"):
            inner = getattr(widget, attr, None)
            if inner is not None and focused == inner:
                return True
        return False

    def _mark_alert_email_dirty(self, _event: Any = None) -> None:
        self._alert_email_dirty = True

    def _mark_alert_auto_shutdown_dirty(self) -> None:
        self._alert_auto_shutdown_dirty = True

    def _cancel_timer_handle(self, attr_name: str) -> None:
        handle = getattr(self, attr_name, None)
        if handle is not None:
            setattr(self, attr_name, None)
            try:
                self.after_cancel(handle)
            except Exception:
                pass

    def _cancel_scheduled_timers(self) -> None:
        self._is_closing = True
        self._is_destroyed = True
        for attr in ("_polling_after_id", "_ui_queue_after_id", "_countdown_after_id"):
            self._cancel_timer_handle(attr)

    def _cancel_polling_timers(self) -> None:
        self._cancel_scheduled_timers()

    def destroy(self):
        self._cancel_scheduled_timers()
        super().destroy()

    def _build_header(self):
        self.header_frame = ctk.CTkFrame(
            self, corner_radius=12, fg_color="#1e293b"
        )
        self.header_frame.pack(fill="x", padx=16, pady=(16, 8))

        inner = ctk.CTkFrame(self.header_frame, fg_color="transparent")
        inner.pack(fill="x", padx=16, pady=12)

        # Row 1: Title + Quick Action Buttons directly after the title
        title_row = ctk.CTkFrame(inner, fg_color="transparent")
        title_row.pack(fill="x", anchor="w")

        server_name = self.config_manager.get(
            "server_name", "Linux VPS (example.com)"
        )
        self.lbl_server_title = ctk.CTkLabel(
            title_row,
            text=f"🖥️ {server_name}",
            font=ctk.CTkFont(size=18, weight="bold"),
            text_color="#f8fafc",
        )
        self.lbl_server_title.pack(side="left")

        # Buttons immediately following the title
        btn_box = ctk.CTkFrame(title_row, fg_color="transparent")
        btn_box.pack(side="left", padx=(14, 0))

        self.btn_refresh = ctk.CTkButton(
            btn_box,
            text="🔄 Check Now",
            width=96,
            height=26,
            command=self._on_check_now_clicked,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_refresh.pack(side="left", padx=3)

        self.btn_reboot = ctk.CTkButton(
            btn_box,
            text="🔄 Reboot Server",
            width=112,
            height=26,
            command=self.prompt_server_reboot,
            fg_color="#dc2626",
            hover_color="#b91c1c",
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_reboot.pack(side="left", padx=3)

        self.btn_ssh = ctk.CTkButton(
            btn_box,
            text="⚡ SSH",
            width=65,
            height=26,
            command=self._launch_ssh,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_ssh.pack(side="left", padx=3)

        self.btn_test = ctk.CTkButton(
            btn_box,
            text="🔔 Test",
            width=60,
            height=26,
            command=self._on_local_test_alert_clicked,
            fg_color="#475569",
            hover_color="#64748b",
            font=ctk.CTkFont(size=11),
        )
        self.btn_test.pack(side="left", padx=3)

        # Row 2: Host info and next check timer
        sub_row = ctk.CTkFrame(inner, fg_color="transparent")
        sub_row.pack(fill="x", anchor="w", pady=(2, 4))

        sub_info = f"Host: {self.config_manager.get('server_host', '192.0.2.10')} • Ubuntu 24.04 LTS"
        self.lbl_server_host = ctk.CTkLabel(
            sub_row,
            text=sub_info,
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
        )
        self.lbl_server_host.pack(side="left")

        self.lbl_countdown = ctk.CTkLabel(
            sub_row,
            text="• ⏱️ Next check in: --",
            font=ctk.CTkFont(size=11),
            text_color="#64748b",
        )
        self.lbl_countdown.pack(side="left", padx=(10, 0))

        # Row 3: Status badge pill & Telemetry row
        status_row = ctk.CTkFrame(inner, fg_color="transparent")
        status_row.pack(fill="x", anchor="w", pady=(2, 0))

        self.badge_status = ctk.CTkLabel(
            status_row,
            text="● INITIALIZING...",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#f8fafc",
            fg_color="#334155",
            corner_radius=8,
            padx=10,
            pady=3,
        )
        self.badge_status.pack(side="left")

        self.lbl_telemetry = ctk.CTkLabel(
            status_row,
            text="⚡ CPU: -- • RAM: -- • Disk: -- • 🛡️ Bans: --",
            font=ctk.CTkFont(size=12),
            text_color="#38bdf8",
        )
        self.lbl_telemetry.pack(side="left", padx=(12, 0))

    def _build_tabs(self):
        self.tabview = ctk.CTkTabview(
            self,
            corner_radius=12,
            segmented_button_selected_color="#0284c7",
            segmented_button_selected_hover_color="#0369a1",
        )
        self.tabview.pack(fill="both", expand=True, padx=16, pady=6)

        self.tab_dashboard = self.tabview.add("📊 Live Monitors")
        self.tab_threats = self.tabview.add("🛡️ Threat Intel (Elastic)")
        self.tab_actions = self.tabview.add("⚡ Server Actions & Reboot")
        self.tab_incidents = self.tabview.add("📋 Incident Log")
        self.tab_manage = self.tabview.add("⚙️ Manage Monitors")
        self.tab_settings = self.tabview.add("🔧 Settings")

        self._build_dashboard_tab()
        self._build_threats_tab()
        self._build_actions_tab()
        self._build_incidents_tab()
        self._build_manage_tab()
        self._build_settings_tab()

    def _build_dashboard_tab(self):
        # 1. System Hardware & Live Resources Banner (CPU, RAM, Disk, Sockets/Uptime)
        self.hw_bar = ctk.CTkFrame(
            self.tab_dashboard, fg_color="#1e293b", corner_radius=10
        )
        self.hw_bar.pack(fill="x", padx=10, pady=(10, 4))

        hw_grid = ctk.CTkFrame(self.hw_bar, fg_color="transparent")
        hw_grid.pack(fill="x", padx=8, pady=8)

        def _make_res_card(title: str, icon_color: str, res_type: str = "cpu"):
            box = ctk.CTkFrame(hw_grid, fg_color="#0f172a", corner_radius=8, cursor="hand2")
            box.pack(side="left", fill="both", expand=True, padx=4, pady=2)

            top_row = ctk.CTkFrame(box, fg_color="transparent")
            top_row.pack(fill="x", padx=10, pady=(7, 2))

            lbl_title = ctk.CTkLabel(
                top_row,
                text=title,
                font=ctk.CTkFont(size=10, weight="bold"),
                text_color="#94a3b8",
            )
            lbl_title.pack(side="left")

            lbl_hint = ctk.CTkLabel(
                top_row,
                text="🔍 Breakdown",
                font=ctk.CTkFont(size=9, weight="bold"),
                text_color="#38bdf8",
            )
            lbl_hint.pack(side="right")

            lbl_val = ctk.CTkLabel(
                box,
                text="--",
                font=ctk.CTkFont(size=13, weight="bold"),
                text_color=icon_color,
            )
            lbl_val.pack(anchor="w", padx=10, pady=(0, 2))

            prog = ctk.CTkProgressBar(box, height=5, corner_radius=3)
            prog.set(0)
            prog.pack(fill="x", padx=10, pady=(2, 3))

            lbl_sub = ctk.CTkLabel(
                box,
                text="--",
                font=ctk.CTkFont(size=10),
                text_color="#64748b",
            )
            lbl_sub.pack(anchor="w", padx=10, pady=(0, 7))

            def _on_card_click(event=None):
                self._open_resource_dialog(res_type)

            for w in (box, top_row, lbl_title, lbl_hint, lbl_val, prog, lbl_sub):
                w.bind("<Button-1>", _on_card_click)

            # Smooth hover styling
            def _enter(e):
                box.configure(fg_color="#1e293b")
            def _leave(e):
                box.configure(fg_color="#0f172a")

            box.bind("<Enter>", _enter)
            box.bind("<Leave>", _leave)

            return lbl_val, prog, lbl_sub

        self.lbl_hw_cpu_val, self.prog_hw_cpu, self.lbl_hw_cpu_sub = _make_res_card("⚡ CPU LOAD & CORES", "#38bdf8", "cpu")
        self.lbl_hw_ram_val, self.prog_hw_ram, self.lbl_hw_ram_sub = _make_res_card("🧠 SYSTEM RAM", "#a855f7", "ram")
        self.lbl_hw_disk_val, self.prog_hw_disk, self.lbl_hw_disk_sub = _make_res_card("💾 ROOT DISK STORAGE (/)", "#10b981", "disk")
        self.lbl_hw_sys_val, self.prog_hw_sys, self.lbl_hw_sys_sub = _make_res_card("🌐 SYSTEM & NETWORK", "#f59e0b", "cpu")

        # 2. Monitors Summary Bar
        self.stats_bar = ctk.CTkFrame(
            self.tab_dashboard, fg_color="#1e293b", corner_radius=8
        )
        self.stats_bar.pack(fill="x", padx=10, pady=(4, 6))

        self.lbl_stat_monitors = ctk.CTkLabel(
            self.stats_bar,
            text="Monitors: 0 Active",
            font=ctk.CTkFont(weight="bold"),
            text_color="#f8fafc",
        )
        self.lbl_stat_monitors.pack(side="left", padx=16, pady=6)

        self.lbl_stat_uptime = ctk.CTkLabel(
            self.stats_bar,
            text="Uptime: 100.0%",
            font=ctk.CTkFont(weight="bold"),
            text_color="#10b981",
        )
        self.lbl_stat_uptime.pack(side="left", padx=16, pady=6)

        self.lbl_stat_avg_latency = ctk.CTkLabel(
            self.stats_bar,
            text="Avg Latency: -- ms",
            font=ctk.CTkFont(weight="bold"),
            text_color="#38bdf8",
        )
        self.lbl_stat_avg_latency.pack(side="left", padx=16, pady=6)

        self.scroll_cards = ctk.CTkScrollableFrame(
            self.tab_dashboard, fg_color="transparent"
        )
        self.scroll_cards.pack(fill="both", expand=True, padx=6, pady=4)

    # ---------------- 🛡️ Elastic Threat Intelligence Tab ----------------

    def _build_threats_tab(self):
        outer = ctk.CTkFrame(self.tab_threats, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=8, pady=8)

        # Top Threat Summary Bar
        threat_bar = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        threat_bar.pack(fill="x", padx=4, pady=(0, 8))

        self.lbl_threat_attacks24h = ctk.CTkLabel(
            threat_bar,
            text="🔴 Attacks (24h): --",
            font=ctk.CTkFont(weight="bold", size=13),
            text_color="#f87171",
        )
        self.lbl_threat_attacks24h.pack(side="left", padx=14, pady=10)

        self.lbl_threat_bans = ctk.CTkLabel(
            threat_bar,
            text="🚫 Active Bans: --",
            font=ctk.CTkFont(weight="bold", size=13),
            text_color="#fb923c",
        )
        self.lbl_threat_bans.pack(side="left", padx=14, pady=10)

        self.lbl_threat_country = ctk.CTkLabel(
            threat_bar,
            text="🌍 Top Origin: --",
            font=ctk.CTkFont(weight="bold", size=13),
            text_color="#38bdf8",
        )
        self.lbl_threat_country.pack(side="left", padx=14, pady=10)

        self.lbl_threat_target = ctk.CTkLabel(
            threat_bar,
            text="🎯 Top Target: --",
            font=ctk.CTkFont(weight="bold", size=13),
            text_color="#c084fc",
        )
        self.lbl_threat_target.pack(side="left", padx=14, pady=10)

        btn_refresh_threats = ctk.CTkButton(
            threat_bar,
            text="🔄 Refresh Intel",
            width=110,
            command=self._fetch_threat_intel_async,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold"),
        )
        btn_refresh_threats.pack(side="right", padx=14, pady=8)

        # Sub-Tab Navigation for Threats
        self.threat_tabview = ctk.CTkTabview(
            outer,
            corner_radius=10,
            segmented_button_selected_color="#0284c7",
            segmented_button_selected_hover_color="#0369a1",
        )
        self.threat_tabview.pack(fill="both", expand=True, padx=0, pady=0)

        self.sub_attackers = self.threat_tabview.add("👥 Who is Attacking & How Often")
        self.sub_targets = self.threat_tabview.add("🎯 What They Are Going After")
        self.sub_feed = self.threat_tabview.add("🔴 Live Attack Feed (Elastic)")
        self.sub_bans = self.threat_tabview.add("🚫 Active Bans & Manual Ban Tool")
        self.sub_integrity = self.threat_tabview.add("🚨 Intruder & File Integrity (FIM)")
        self.sub_alerts = self.threat_tabview.add("🔔 Alerts & Registrations")

        self._build_sub_attackers()
        self._build_sub_targets()
        self._build_sub_feed()
        self._build_sub_bans()
        self._build_sub_integrity()
        self._build_sub_alerts()

    def _build_sub_attackers(self):
        desc = ctk.CTkLabel(
            self.sub_attackers,
            text="Top Attacking IP Addresses ranked by total attack attempts (SSH brute force & Web probes):",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#94a3b8",
        )
        desc.pack(anchor="w", padx=10, pady=(6, 4))

        self.scroll_attackers = ctk.CTkScrollableFrame(self.sub_attackers, fg_color="transparent")
        self.scroll_attackers.pack(fill="both", expand=True, padx=4, pady=4)

    def _build_sub_targets(self):
        container = ctk.CTkFrame(self.sub_targets, fg_color="transparent")
        container.pack(fill="both", expand=True, padx=6, pady=6)

        # Left Column: Targeted Usernames / Paths
        col_left = ctk.CTkFrame(container, fg_color="#1e293b", corner_radius=10)
        col_left.pack(side="left", fill="both", expand=True, padx=4, pady=4)

        ctk.CTkLabel(
            col_left,
            text="🎯 Targeted Attack Vectors & Usernames",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#38bdf8",
        ).pack(anchor="w", padx=14, pady=(12, 6))

        self.scroll_targets = ctk.CTkScrollableFrame(col_left, fg_color="transparent")
        self.scroll_targets.pack(fill="both", expand=True, padx=6, pady=4)

        # Right Column: Attack Origins by Country
        col_right = ctk.CTkFrame(container, fg_color="#1e293b", corner_radius=10)
        col_right.pack(side="right", fill="both", expand=True, padx=4, pady=4)

        ctk.CTkLabel(
            col_right,
            text="🌍 Attack Volume by Origin Country",
            font=ctk.CTkFont(size=14, weight="bold"),
            text_color="#c084fc",
        ).pack(anchor="w", padx=14, pady=(12, 6))

        self.scroll_countries = ctk.CTkScrollableFrame(col_right, fg_color="transparent")
        self.scroll_countries.pack(fill="both", expand=True, padx=6, pady=4)

    def _build_sub_feed(self):
        outer_feed = ctk.CTkFrame(self.sub_feed, fg_color="transparent")
        outer_feed.pack(fill="both", expand=True, padx=6, pady=6)

        # Top Search / Inspect Bar
        bar_feed = ctk.CTkFrame(outer_feed, fg_color="#1e293b", corner_radius=8)
        bar_feed.pack(fill="x", padx=4, pady=(0, 6))

        ctk.CTkLabel(
            bar_feed,
            text="🔍 Inspect any IP from feed:",
            font=ctk.CTkFont(weight="bold"),
            text_color="#cbd5e1",
        ).pack(side="left", padx=(14, 6), pady=8)

        self.entry_feed_inspect = ctk.CTkEntry(
            bar_feed, placeholder_text="e.g. 109.160.32.63", width=220
        )
        self.entry_feed_inspect.pack(side="left", padx=4, pady=8)

        btn_feed_trace = ctk.CTkButton(
            bar_feed,
            text="🔍 Inspect & Trace",
            width=130,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_feed_inspect_clicked,
        )
        btn_feed_trace.pack(side="left", padx=8, pady=8)

        desc = ctk.CTkLabel(
            outer_feed,
            text="Real-Time Attack Stream from Elasticsearch index `server-attacks` (Chronological):",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#94a3b8",
        )
        desc.pack(anchor="w", padx=10, pady=(4, 2))

        self.txt_attack_feed = ctk.CTkTextbox(
            outer_feed,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#0f172a",
            text_color="#e2e8f0",
            wrap="none",
        )
        self.txt_attack_feed.pack(fill="both", expand=True, padx=4, pady=4)

    def _build_sub_bans(self):
        outer = ctk.CTkFrame(self.sub_bans, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=6, pady=6)

        # Manual Ban & Inspection Bar
        tool_bar = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=8)
        tool_bar.pack(fill="x", padx=4, pady=(4, 8))

        ctk.CTkLabel(
            tool_bar,
            text="IP Address:",
            font=ctk.CTkFont(weight="bold"),
            text_color="#cbd5e1",
        ).pack(side="left", padx=(14, 6), pady=10)

        self.entry_manual_ip = ctk.CTkEntry(
            tool_bar, placeholder_text="e.g. 148.153.50.179", width=180
        )
        self.entry_manual_ip.pack(side="left", padx=4, pady=10)

        btn_inspect_manual = ctk.CTkButton(
            tool_bar,
            text="🔍 Inspect & Trace",
            width=130,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_manual_inspect_clicked,
        )
        btn_inspect_manual.pack(side="left", padx=6, pady=10)

        btn_ban_manual = ctk.CTkButton(
            tool_bar,
            text="🚫 Ban IP Now",
            width=110,
            fg_color="#dc2626",
            hover_color="#991b1b",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_manual_ban_clicked,
        )
        btn_ban_manual.pack(side="left", padx=6, pady=10)

        btn_unban_manual = ctk.CTkButton(
            tool_bar,
            text="✅ Unban IP",
            width=100,
            fg_color="#059669",
            hover_color="#047857",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_manual_unban_clicked,
        )
        btn_unban_manual.pack(side="left", padx=6, pady=10)

        btn_autoban = ctk.CTkButton(
            tool_bar,
            text="⚡ Auto-Ban (≥50 Attacks)",
            width=200,
            fg_color="#7f1d1d",
            hover_color="#991b1b",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_autoban_clicked,
        )
        btn_autoban.pack(side="right", padx=14, pady=10)

        # Active Bans List
        bans_hdr_frame = ctk.CTkFrame(outer, fg_color="transparent")
        bans_hdr_frame.pack(fill="x", padx=4, pady=(6, 4))

        self.lbl_active_bans_title = ctk.CTkLabel(
            bans_hdr_frame,
            text="Active Fail2Ban Jails & Banned IPs on Server:",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#fb923c",
        )
        self.lbl_active_bans_title.pack(side="left", padx=6)

        self.scroll_bans = ctk.CTkScrollableFrame(outer, fg_color="transparent")
        self.scroll_bans.pack(fill="both", expand=True, padx=4, pady=4)

    def _fetch_threat_intel_async(self):
        if not self._begin_endpoint_request("threat_intel"):
            return

        def _worker():
            try:
                data = self.remote_ops.get_threat_intelligence()
                if data:
                    self._enqueue_ui_callback(lambda d=data: self._apply_threat_intel(d))
            except Exception:
                pass
            finally:
                self._end_endpoint_request("threat_intel")

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            self._end_endpoint_request("threat_intel")
            raise

        # Also fetch FIM & active sessions, alert config, and user registrations (each guarded)
        self._fetch_integrity_data_async()
        self._fetch_alert_config_async()
        self._fetch_registrations_async()

    def _apply_threat_intel(self, data: Dict[str, Any]):
        self.threat_intel_cache = data

        total = data.get("total_attacks", 0)
        a24h = data.get("attacks_24h", 0)
        bans_cnt = data.get("active_bans_count", 0)
        top_ips = data.get("top_ips", [])
        top_targets = data.get("top_targets", [])
        top_countries = data.get("top_countries", [])
        feed = data.get("recent_feed", [])
        active_bans = data.get("active_bans", [])

        # Update Top Threat Summary Bar
        self.lbl_threat_attacks24h.configure(text=f"🔴 Attacks (24h): {a24h:,}")
        self.lbl_threat_bans.configure(text=f"🚫 Active Bans: {bans_cnt}")
        top_c_str = f"{top_countries[0]['country']} ({top_countries[0]['count']:,})" if top_countries else "--"
        self.lbl_threat_country.configure(text=f"🌍 Top Origin: {top_c_str}")
        top_t_str = f"{top_targets[0]['target']} ({top_targets[0]['count']:,})" if top_targets else "--"
        self.lbl_threat_target.configure(text=f"🎯 Top Target: {top_t_str}")

        # Update Top Header Telemetry pill with active bans count
        cur_telem = self.lbl_telemetry.cget("text")
        if "• 🛡️ Bans:" in cur_telem:
            base_telem = cur_telem.split("• 🛡️ Bans:")[0].strip()
            self.lbl_telemetry.configure(text=f"{base_telem} • 🛡️ Bans: {bans_cnt}")

        # Render 1: Top Attackers Leaderboard
        attackers_snapshot = self._serialize_snapshot(top_ips)
        if self._list_snapshots.get("scroll_attackers") != attackers_snapshot:
            self._list_snapshots["scroll_attackers"] = attackers_snapshot
            attackers_y = self._get_scroll_yview(self.scroll_attackers)
            for w in self.scroll_attackers.winfo_children():
                w.destroy()

            for idx, item in enumerate(top_ips):
                row = ctk.CTkFrame(self.scroll_attackers, fg_color="#1e293b", corner_radius=8)
                row.pack(fill="x", pady=3)

                # Rank badge
                ctk.CTkLabel(
                    row,
                    text=f"#{idx+1}",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    width=35,
                    text_color="#94a3b8",
                ).pack(side="left", padx=(10, 4), pady=8)

                # IP & Country
                ip_str = item.get("ip", "")
                c_str = item.get("country", "Unknown")
                is_banned = item.get("is_banned", False)
                ctk.CTkLabel(
                    row,
                    text=f"{ip_str}  ({c_str})",
                    font=ctk.CTkFont(size=13, weight="bold"),
                    text_color="#f8fafc",
                ).pack(side="left", padx=6)

                # Attack count
                cnt = item.get("count", 0)
                ctk.CTkLabel(
                    row,
                    text=f"{cnt:,} Attacks",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    text_color="#ffffff",
                    fg_color="#7f1d1d" if cnt > 1000 else "#b45309",
                    corner_radius=6,
                    padx=8,
                    pady=3,
                ).pack(side="left", padx=12)

                # Status pill & Ban/Unban Button
                if is_banned:
                    ctk.CTkLabel(
                        row,
                        text="🚫 BANNED",
                        font=ctk.CTkFont(size=11, weight="bold"),
                        text_color="#f87171",
                        padx=6,
                    ).pack(side="right", padx=6)

                    btn_action = ctk.CTkButton(
                        row,
                        text="Unban",
                        width=70,
                        height=28,
                        fg_color="#334155",
                        hover_color="#475569",
                        command=lambda ip=ip_str: self._on_unban_ip_clicked(ip),
                    )
                    btn_action.pack(side="right", padx=6)
                else:
                    btn_action = ctk.CTkButton(
                        row,
                        text="🚫 Ban IP",
                        width=75,
                        height=28,
                        fg_color="#dc2626",
                        hover_color="#991b1b",
                        command=lambda ip=ip_str: self._on_ban_ip_clicked(ip),
                    )
                    btn_action.pack(side="right", padx=6)

                # Inspect & Trace button
                btn_inspect = ctk.CTkButton(
                    row,
                    text="🔍 Trace & Inspect",
                    width=125,
                    height=28,
                    fg_color="#0284c7",
                    hover_color="#0369a1",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    command=lambda ip=ip_str: self._open_ip_inspector(ip),
                )
                btn_inspect.pack(side="right", padx=6)
            self._restore_scroll_yview(self.scroll_attackers, attackers_y)

        # Render 2: Targets & Countries
        targets_snapshot = self._serialize_snapshot(top_targets)
        if self._list_snapshots.get("scroll_targets") != targets_snapshot:
            self._list_snapshots["scroll_targets"] = targets_snapshot
            targets_y = self._get_scroll_yview(self.scroll_targets)
            for w in self.scroll_targets.winfo_children():
                w.destroy()
            for item in top_targets:
                row = ctk.CTkFrame(self.scroll_targets, fg_color="#0f172a", corner_radius=6)
                row.pack(fill="x", pady=2)
                ctk.CTkLabel(
                    row,
                    text=item.get("target", ""),
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#cbd5e1",
                ).pack(side="left", padx=10, pady=6)
                ctk.CTkLabel(
                    row,
                    text=f"{item.get('count', 0):,} hits",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    text_color="#38bdf8",
                ).pack(side="right", padx=10, pady=6)
            self._restore_scroll_yview(self.scroll_targets, targets_y)

        countries_snapshot = self._serialize_snapshot(top_countries)
        if self._list_snapshots.get("scroll_countries") != countries_snapshot:
            self._list_snapshots["scroll_countries"] = countries_snapshot
            countries_y = self._get_scroll_yview(self.scroll_countries)
            for w in self.scroll_countries.winfo_children():
                w.destroy()
            for item in top_countries:
                row = ctk.CTkFrame(self.scroll_countries, fg_color="#0f172a", corner_radius=6)
                row.pack(fill="x", pady=2)
                ctk.CTkLabel(
                    row,
                    text=item.get("country", ""),
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#cbd5e1",
                ).pack(side="left", padx=10, pady=6)
                ctk.CTkLabel(
                    row,
                    text=f"{item.get('count', 0):,} hits",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    text_color="#c084fc",
                ).pack(side="right", padx=10, pady=6)
            self._restore_scroll_yview(self.scroll_countries, countries_y)

        # Render 3: Live Feed Text
        self.txt_attack_feed.delete("1.0", "end")
        for ev in feed:
            ts = ev.get("@timestamp", "")[:19].replace("T", " ")
            ip = ev.get("attacker_ip", "")
            c = ev.get("country", "Unknown")
            tgt = ev.get("target", "")
            act = ev.get("action_taken", "")
            line = f"[{ts}] [{c:15}] IP: {ip:15} -> {tgt} ({act})\n"
            self.txt_attack_feed.insert("end", line)

        # Render 4: Active Bans List
        if hasattr(self, "lbl_active_bans_title"):
            self.lbl_active_bans_title.configure(text=f"Active Fail2Ban Jails & Banned IPs on Server ({bans_cnt} Active):")

        bans_snapshot = self._serialize_snapshot(active_bans)
        if self._list_snapshots.get("scroll_bans") != bans_snapshot:
            self._list_snapshots["scroll_bans"] = bans_snapshot
            bans_y = self._get_scroll_yview(self.scroll_bans)
            for w in self.scroll_bans.winfo_children():
                w.destroy()
            for b in active_bans:
                row = ctk.CTkFrame(self.scroll_bans, fg_color="#1e293b", corner_radius=6)
                row.pack(fill="x", pady=2)
                ip_val = b.get("ip", "")
                c_val = b.get("country", "")
                jail_val = b.get("jail", "sshd")
                ctk.CTkLabel(
                    row,
                    text=f"🚫 {ip_val}  ({c_val})  [Jail: {jail_val}]",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#fca5a5",
                ).pack(side="left", padx=10, pady=6)

                btn_un = ctk.CTkButton(
                    row,
                    text="Unban",
                    width=65,
                    height=26,
                    fg_color="#334155",
                    hover_color="#475569",
                    command=lambda ip=ip_val: self._on_unban_ip_clicked(ip),
                )
                btn_un.pack(side="right", padx=6, pady=6)

                btn_inspect_ban = ctk.CTkButton(
                    row,
                    text="🔍 Trace & Inspect",
                    width=125,
                    height=26,
                    fg_color="#0284c7",
                    hover_color="#0369a1",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    command=lambda ip=ip_val: self._open_ip_inspector(ip),
                )
                btn_inspect_ban.pack(side="right", padx=6, pady=6)
            self._restore_scroll_yview(self.scroll_bans, bans_y)

    def _open_ip_inspector(self, ip: str):
        clean_ip = ip.strip()
        if not clean_ip:
            return
        IpThreatInspectorDialog(self, clean_ip, self.remote_ops, on_action_callback=self._fetch_threat_intel_async)

    def _on_manual_inspect_clicked(self):
        ip = self.entry_manual_ip.get().strip()
        if ip:
            self._open_ip_inspector(ip)

    def _on_feed_inspect_clicked(self):
        ip = self.entry_feed_inspect.get().strip()
        if ip:
            self._open_ip_inspector(ip)

    def _on_autoban_clicked(self):
        if messagebox.askyesno(
            "Auto-Ban Aggressive Attackers",
            "Automatically ban all attacker IP addresses recorded in Elasticsearch with 50 or more attacks?\n\nThis will enforce drop rules on the VPS firewall for all aggressive bots."
        ):
            def _async():
                ok, banned, msg = self.remote_ops.auto_ban_offenders(threshold=50)
                if ok:
                    self.notifier.log_incident("ALERT", "Auto-Ban Executed", f"Auto-banned {len(banned)} IPs")
                    self.notifier.show_toast("Auto-Ban Enforced", f"Successfully banned {len(banned)} aggressive attacker IPs.")
                    self._enqueue_ui_callback(self._fetch_threat_intel_async)
                    self._enqueue_ui_callback(lambda b=banned: messagebox.showinfo(
                        "Auto-Ban Results",
                        f"Successfully banned {len(b)} attacker IPs with >= 50 attacks:\n\n{', '.join(b) if b else 'All offenders are already banned.'}"
                    ))
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Auto-Ban Error", m))
            threading.Thread(target=_async, daemon=True).start()

    def _on_ban_ip_clicked(self, ip: str):
        if messagebox.askyesno("Ban Attacker IP", f"Ban {ip} on Fail2Ban firewall?"):
            def _async():
                ok, msg = self.remote_ops.ban_attacker_ip(ip)
                if ok:
                    self.notifier.log_incident("ALERT", "Manual IP Ban", f"Banned attacker {ip}")
                    self.notifier.show_toast("IP Banned", f"Attacker {ip} has been blocked.")
                    self._enqueue_ui_callback(self._fetch_threat_intel_async)
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Ban Error", m))
            threading.Thread(target=_async, daemon=True).start()

    def _on_unban_ip_clicked(self, ip: str):
        if messagebox.askyesno("Unban IP", f"Unban {ip} on Fail2Ban?"):
            def _async():
                ok, msg = self.remote_ops.unban_attacker_ip(ip)
                if ok:
                    self.notifier.log_incident("INFO", "IP Unban", f"Unbanned {ip}")
                    self.notifier.show_toast("IP Unbanned", f"{ip} has been unbanned.")
                    self._enqueue_ui_callback(self._fetch_threat_intel_async)
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Unban Error", m))
            threading.Thread(target=_async, daemon=True).start()

    def _on_manual_ban_clicked(self):
        ip = self.entry_manual_ip.get().strip()
        if ip:
            self._on_ban_ip_clicked(ip)
            self.entry_manual_ip.delete(0, "end")

    def _on_manual_unban_clicked(self):
        ip = self.entry_manual_ip.get().strip()
        if ip:
            self._on_unban_ip_clicked(ip)
            self.entry_manual_ip.delete(0, "end")

    def _build_sub_integrity(self):
        outer = ctk.CTkFrame(self.sub_integrity, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=6, pady=6)

        # 1. Top Summary & Control Bar
        bar_top = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=8)
        bar_top.pack(fill="x", padx=4, pady=(2, 8))

        self.lbl_fim_files_count = ctk.CTkLabel(
            bar_top,
            text="📁 Watched Files: 4,020 (FIM Active)",
            font=ctk.CTkFont(weight="bold", size=12),
            text_color="#38bdf8",
        )
        self.lbl_fim_files_count.pack(side="left", padx=12, pady=8)

        self.lbl_fim_status = ctk.CTkLabel(
            bar_top,
            text="🛡️ FIM Engine: ACTIVE",
            font=ctk.CTkFont(weight="bold", size=12),
            text_color="#4ade80",
        )
        self.lbl_fim_status.pack(side="left", padx=12, pady=8)

        self.lbl_sessions_count = ctk.CTkLabel(
            bar_top,
            text="👤 Active SSH: --",
            font=ctk.CTkFont(weight="bold", size=12),
            text_color="#fb923c",
        )
        self.lbl_sessions_count.pack(side="left", padx=12, pady=8)

        btn_rebaseline = ctk.CTkButton(
            bar_top,
            text="📸 Re-Baseline Files",
            width=140,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._on_rebaseline_clicked,
        )
        btn_rebaseline.pack(side="right", padx=10, pady=6)

        btn_refresh_fim = ctk.CTkButton(
            bar_top,
            text="🔄 Refresh",
            width=90,
            height=28,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(size=11, weight="bold"),
            command=self._fetch_integrity_data_async,
        )
        btn_refresh_fim.pack(side="right", padx=6, pady=6)

        # 2. Split Screen: Upper Section = Active SSH Sessions, Lower Section = Tampering Alerts
        paned = ctk.CTkFrame(outer, fg_color="transparent")
        paned.pack(fill="both", expand=True, padx=2, pady=2)

        # Upper Container: Active Sessions
        box_sessions = ctk.CTkFrame(paned, fg_color="#1e293b", corner_radius=10)
        box_sessions.pack(fill="x", padx=2, pady=(0, 6))

        sess_hdr = ctk.CTkFrame(box_sessions, fg_color="transparent")
        sess_hdr.pack(fill="x", padx=12, pady=(8, 4))

        ctk.CTkLabel(
            sess_hdr,
            text="👤 Established SSH Sessions & Intruder Lockout",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#fb923c",
        ).pack(side="left")

        ctk.CTkLabel(
            sess_hdr,
            text="Real-time socket monitoring on port 22 with one-click lethal termination.",
            font=ctk.CTkFont(size=11),
            text_color="#94a3b8",
        ).pack(side="left", padx=12)

        self.scroll_sessions = ctk.CTkScrollableFrame(box_sessions, height=130, fg_color="transparent")
        self.scroll_sessions.pack(fill="both", expand=True, padx=8, pady=(0, 8))

        # Lower Container: Integrity & Tampering Alerts Feed
        box_alerts = ctk.CTkFrame(paned, fg_color="#1e293b", corner_radius=10)
        box_alerts.pack(fill="both", expand=True, padx=2, pady=(6, 0))

        alerts_hdr = ctk.CTkFrame(box_alerts, fg_color="transparent")
        alerts_hdr.pack(fill="x", padx=12, pady=(8, 4))

        ctk.CTkLabel(
            alerts_hdr,
            text="🚨 Host Integrity Violations & Kernel Audit Stream",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#f87171",
        ).pack(side="left")

        ctk.CTkLabel(
            alerts_hdr,
            text="Real-time detection of modified SSH keys, backdoor uploads, reverse shells, and privilege tampering.",
            font=ctk.CTkFont(size=11),
            text_color="#94a3b8",
        ).pack(side="left", padx=12)

        self.scroll_integrity_alerts = ctk.CTkScrollableFrame(box_alerts, fg_color="transparent")
        self.scroll_integrity_alerts.pack(fill="both", expand=True, padx=8, pady=(0, 8))

    def _fetch_integrity_data_async(self):
        if not self._begin_endpoint_request("integrity"):
            return

        def _worker():
            try:
                data = self.remote_ops.get_integrity_status()
                if data:
                    self._enqueue_ui_callback(lambda d=data: self._apply_integrity_data(d))
            except Exception:
                pass
            finally:
                self._end_endpoint_request("integrity")

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            self._end_endpoint_request("integrity")
            raise

    def _apply_integrity_data(self, data: Dict[str, Any]):
        wf_cnt = data.get("watched_files_count", 0)
        sessions = data.get("active_sessions", [])
        alerts = data.get("recent_alerts", [])

        if hasattr(self, "lbl_fim_files_count"):
            self.lbl_fim_files_count.configure(text=f"📁 Watched Files: {wf_cnt:,} (FIM Active)")
        if hasattr(self, "lbl_sessions_count"):
            self.lbl_sessions_count.configure(text=f"👤 Active SSH Sessions: {len(sessions)}")

        # 1. Render Active SSH Sessions
        sessions_snapshot = self._serialize_snapshot(sessions)
        if self._list_snapshots.get("scroll_sessions") != sessions_snapshot:
            self._list_snapshots["scroll_sessions"] = sessions_snapshot
            sessions_y = self._get_scroll_yview(self.scroll_sessions)
            for w in self.scroll_sessions.winfo_children():
                w.destroy()

            if not sessions:
                ctk.CTkLabel(
                    self.scroll_sessions,
                    text="🟢 No established SSH sessions detected on port 22.",
                    font=ctk.CTkFont(size=12),
                    text_color="#94a3b8",
                ).pack(anchor="w", padx=10, pady=8)
            else:
                for s in sessions:
                    row = ctk.CTkFrame(self.scroll_sessions, fg_color="#0f172a", corner_radius=8)
                    row.pack(fill="x", pady=3)

                    ip = s.get("remote_ip", "")
                    pid = s.get("pid", 0)
                    user = s.get("user", "root")
                    is_trusted = s.get("is_trusted", False)
                    city = s.get("city", "Unknown")
                    country = s.get("country", "Unknown")
                    isp = s.get("isp", "Unknown")

                    if is_trusted:
                        badge_color = "#064e3b"
                        badge_text = "🟢 TRUSTED ADMIN"
                        badge_txt_color = "#6ee7b7"
                    else:
                        badge_color = "#7f1d1d"
                        badge_text = "🚨 UNTRUSTED INTRUDER"
                        badge_txt_color = "#fca5a5"

                    ctk.CTkLabel(
                        row,
                        text=badge_text,
                        font=ctk.CTkFont(size=11, weight="bold"),
                        fg_color=badge_color,
                        text_color=badge_txt_color,
                        corner_radius=6,
                        padx=8,
                        pady=3,
                    ).pack(side="left", padx=(10, 6), pady=8)

                    info_str = f"User: {user}  •  IP: {ip}  •  PID: {pid}  •  {city}, {country} ({isp})"
                    ctk.CTkLabel(
                        row,
                        text=info_str,
                        font=ctk.CTkFont(size=12, weight="bold"),
                        text_color="#f8fafc" if is_trusted else "#f87171",
                    ).pack(side="left", padx=8)

                    # Buttons on Right
                    if not is_trusted:
                        btn_ban_kill = ctk.CTkButton(
                            row,
                            text="🚨 Kill & Ban",
                            width=95,
                            height=26,
                            fg_color="#dc2626",
                            hover_color="#991b1b",
                            font=ctk.CTkFont(size=11, weight="bold"),
                            command=lambda p=pid, i=ip: self._on_kill_session_clicked(p, i, ban=True),
                        )
                        btn_ban_kill.pack(side="right", padx=4)

                        btn_kill = ctk.CTkButton(
                            row,
                            text="⚡ Kill Session",
                            width=95,
                            height=26,
                            fg_color="#b45309",
                            hover_color="#92400e",
                            font=ctk.CTkFont(size=11, weight="bold"),
                            command=lambda p=pid, i=ip: self._on_kill_session_clicked(p, i, ban=False),
                        )
                        btn_kill.pack(side="right", padx=4)

                        btn_trust = ctk.CTkButton(
                            row,
                            text="⭐ Trust IP",
                            width=80,
                            height=26,
                            fg_color="#059669",
                            hover_color="#047857",
                            font=ctk.CTkFont(size=11, weight="bold"),
                            command=lambda i=ip: self._on_trust_ip_clicked(i),
                        )
                        btn_trust.pack(side="right", padx=4)
                    else:
                        btn_kill = ctk.CTkButton(
                            row,
                            text="Disconnect",
                            width=85,
                            height=26,
                            fg_color="#334155",
                            hover_color="#475569",
                            font=ctk.CTkFont(size=11, weight="bold"),
                            command=lambda p=pid, i=ip: self._on_kill_session_clicked(p, i, ban=False),
                        )
                        btn_kill.pack(side="right", padx=4)

                    btn_trace = ctk.CTkButton(
                        row,
                        text="🔍 Trace",
                        width=70,
                        height=26,
                        fg_color="#0284c7",
                        hover_color="#0369a1",
                        font=ctk.CTkFont(size=11, weight="bold"),
                        command=lambda i=ip: self._open_ip_inspector(i),
                    )
                    btn_trace.pack(side="right", padx=(4, 8))
            self._restore_scroll_yview(self.scroll_sessions, sessions_y)

        # 2. Render Host Integrity & Tampering Alerts Feed
        alerts_snapshot = self._serialize_snapshot(alerts)
        if self._list_snapshots.get("scroll_integrity_alerts") != alerts_snapshot:
            self._list_snapshots["scroll_integrity_alerts"] = alerts_snapshot
            alerts_y = self._get_scroll_yview(self.scroll_integrity_alerts)
            for w in self.scroll_integrity_alerts.winfo_children():
                w.destroy()

            if not alerts:
                ctk.CTkLabel(
                    self.scroll_integrity_alerts,
                    text="🟢 All monitored files and kernel audit probes are pristine. No tampering detected.",
                    font=ctk.CTkFont(size=12),
                    text_color="#94a3b8",
                ).pack(anchor="w", padx=10, pady=8)
            else:
                for a in alerts:
                    row = ctk.CTkFrame(self.scroll_integrity_alerts, fg_color="#0f172a", corner_radius=8)
                    row.pack(fill="x", pady=2)

                    ts = a.get("@timestamp", "")[:19].replace("T", " ")
                    sev = a.get("severity", "MEDIUM").upper()
                    details = a.get("details", "")

                    if sev == "CRITICAL":
                        s_bg = "#7f1d1d"
                        s_fg = "#fca5a5"
                    elif sev == "HIGH":
                        s_bg = "#b45309"
                        s_fg = "#fed7aa"
                    else:
                        s_bg = "#334155"
                        s_fg = "#94a3b8"

                    ctk.CTkLabel(
                        row,
                        text=sev,
                        font=ctk.CTkFont(size=10, weight="bold"),
                        fg_color=s_bg,
                        text_color=s_fg,
                        corner_radius=4,
                        padx=6,
                        pady=2,
                    ).pack(side="left", padx=(8, 4), pady=6)

                    ctk.CTkLabel(
                        row,
                        text=f"[{ts}]",
                        font=ctk.CTkFont(family="Consolas", size=11),
                        text_color="#94a3b8",
                    ).pack(side="left", padx=4)

                    ctk.CTkLabel(
                        row,
                        text=details,
                        font=ctk.CTkFont(size=12, weight="bold"),
                        text_color="#f8fafc",
                        wraplength=640,
                        justify="left",
                    ).pack(side="left", padx=8)
            self._restore_scroll_yview(self.scroll_integrity_alerts, alerts_y)

    def _on_kill_session_clicked(self, pid: int, ip: str, ban: bool = False):
        action_name = "Kill Session & Ban IP" if ban else "Kill Session"
        if messagebox.askyesno(
            action_name,
            f"{action_name} for PID {pid} (IP {ip})?\n\nThis will immediately sever the SSH connection with SIGKILL" +
            (" and add the IP to Fail2Ban firewall drop rules." if ban else ".")
        ):
            def _async():
                ok, msg = self.remote_ops.kill_ssh_session(pid=pid, ip=ip, ban=ban)
                if ok:
                    self.notifier.log_incident("ALERT", "Session Terminated", f"Killed PID {pid} (IP: {ip})")
                    self.notifier.show_toast("Session Killed", f"Session {pid} ({ip}) was terminated.")
                    self._enqueue_ui_callback(self._fetch_integrity_data_async)
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Kill Error", m))
            threading.Thread(target=_async, daemon=True).start()

    def _on_trust_ip_clicked(self, ip: str):
        if messagebox.askyesno(
            "Trust IP Address",
            f"Add {ip} to trusted administrator IPs?\n\nSessions from this IP will be recognized as authorized."
        ):
            def _async():
                ok, msg = self.remote_ops.trust_ip_address(ip, action="add")
                if ok:
                    self.notifier.show_toast("IP Trusted", f"{ip} marked as trusted.")
                    self._enqueue_ui_callback(self._fetch_integrity_data_async)
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Trust Error", m))
            threading.Thread(target=_async, daemon=True).start()

    def _on_rebaseline_clicked(self):
        if messagebox.askyesno(
            "Re-Baseline Monitored Files",
            "Recompute the File Integrity Monitoring baseline?\n\nUse this after legitimate code deployments, system updates, or key additions to accept current files as the new normal."
        ):
            def _async():
                ok, msg = self.remote_ops.rebaseline_fim()
                if ok:
                    self.notifier.show_toast("Baseline Updated", msg)
                    self._enqueue_ui_callback(self._fetch_integrity_data_async)
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showinfo("Baseline Updated", f"FIM baseline re-indexed successfully.\n\n{m}"))
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Rebaseline Error", m))
            threading.Thread(target=_async, daemon=True).start()

    # ---------------- 🔔 Alerts & Registrations Tab ----------------

    def _build_sub_alerts(self):
        outer = ctk.CTkScrollableFrame(self.sub_alerts, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=6, pady=6)
        self.scroll_alerts_outer = outer

        # ---------------- Section 1: Critical Intrusion Alerts & Emergency Lockdown ----------------
        card_alerts = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_alerts.pack(fill="x", padx=4, pady=(2, 8))

        top_row = ctk.CTkFrame(card_alerts, fg_color="transparent")
        top_row.pack(fill="x", padx=16, pady=(14, 6))

        ctk.CTkLabel(
            top_row,
            text="🚨 Critical Intrusion Alerts & Emergency Lockdown Safeguard",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#f87171",
        ).pack(side="left")

        self.lbl_alert_status_badge = ctk.CTkLabel(
            top_row,
            text="● SENTINEL READY",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#4ade80",
            fg_color="#14532d",
            corner_radius=6,
            padx=10,
            pady=3,
        )
        self.lbl_alert_status_badge.pack(side="right")

        desc_lbl = ctk.CTkLabel(
            card_alerts,
            text=(
                "When a critical compromise is detected (SSH authorized_keys tampering, unauthorized SSH login, "
                "or web reverse shell), the server will automatically snapshot system forensics (active sockets, processes, "
                "auth/caddy logs), dispatch high-priority Email & SMS alerts, and execute an emergency poweroff to protect data."
            ),
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
            wraplength=850,
            justify="left",
        )
        desc_lbl.pack(anchor="w", padx=16, pady=(0, 12))

        # Config Inputs Grid
        grid_frame = ctk.CTkFrame(card_alerts, fg_color="#0f172a", corner_radius=8)
        grid_frame.pack(fill="x", padx=16, pady=(0, 12))
        grid_frame.grid_columnconfigure(1, weight=1)

        # Row 0: Email
        ctk.CTkLabel(
            grid_frame,
            text="Alert Email Address:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#cbd5e1",
        ).grid(row=0, column=0, sticky="w", padx=14, pady=8)

        self.entry_alert_email = ctk.CTkEntry(
            grid_frame,
            placeholder_text="admin@example.com",
            font=ctk.CTkFont(size=12),
        )
        self.entry_alert_email.grid(row=0, column=1, sticky="ew", padx=14, pady=8)
        self.entry_alert_email.insert(0, "admin@example.com")
        self.entry_alert_email.bind("<KeyRelease>", self._mark_alert_email_dirty)
        self.entry_alert_email.bind("<<Paste>>", self._mark_alert_email_dirty)
        self.entry_alert_email.bind("<<Cut>>", self._mark_alert_email_dirty)

        # Row 1: SMS Phone
        ctk.CTkLabel(
            grid_frame,
            text="SMS Mobile Number:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#cbd5e1",
        ).grid(row=1, column=0, sticky="w", padx=14, pady=8)

        sms_row = ctk.CTkFrame(grid_frame, fg_color="transparent")
        sms_row.grid(row=1, column=1, sticky="ew", padx=14, pady=8)

        self.entry_alert_sms = ctk.CTkEntry(
            sms_row,
            placeholder_text="555-010-0000 or gateway emails",
            font=ctk.CTkFont(size=12),
            width=240,
        )
        self.entry_alert_sms.pack(side="left")

        ctk.CTkLabel(
            sms_row,
            text="📱 Xfinity Mobile Gateways (@vtext.com & @mypixmessages.com)",
            font=ctk.CTkFont(size=11),
            text_color="#38bdf8",
        ).pack(side="left", padx=12)

        # Row 2: Gmail App Password
        ctk.CTkLabel(
            grid_frame,
            text="Gmail App Password (16-char):",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#cbd5e1",
        ).grid(row=2, column=0, sticky="w", padx=14, pady=8)

        pw_row = ctk.CTkFrame(grid_frame, fg_color="transparent")
        pw_row.grid(row=2, column=1, sticky="ew", padx=14, pady=8)

        self.entry_smtp_pass = ctk.CTkEntry(
            pw_row,
            placeholder_text="Enter 16-character Google App Password (e.g. abcd efgh ijkl mnop)",
            show="*",
            font=ctk.CTkFont(size=12),
            width=340,
        )
        self.entry_smtp_pass.pack(side="left")

        self.btn_toggle_pw = ctk.CTkButton(
            pw_row,
            text="👁️",
            width=36,
            height=28,
            fg_color="#334155",
            hover_color="#475569",
            command=self._on_toggle_pw_visibility,
        )
        self.btn_toggle_pw.pack(side="left", padx=6)

        self.lbl_pw_status = ctk.CTkLabel(
            pw_row,
            text="⚠️ Not Set (Password needed for email/SMS)",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#fb923c",
        )
        self.lbl_pw_status.pack(side="left", padx=8)

        # Row 3: Auto-Shutdown Switch
        ctk.CTkLabel(
            grid_frame,
            text="Intrusion Safeguard:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#cbd5e1",
        ).grid(row=3, column=0, sticky="w", padx=14, pady=8)

        switch_frame = ctk.CTkFrame(grid_frame, fg_color="transparent")
        switch_frame.grid(row=3, column=1, sticky="ew", padx=14, pady=8)

        self.switch_auto_shutdown = ctk.CTkSwitch(
            switch_frame,
            text="⚡ Automatically shut down server on CRITICAL threat (after emailing forensics)",
            font=ctk.CTkFont(size=12, weight="bold"),
            progress_color="#dc2626",
            command=self._mark_alert_auto_shutdown_dirty,
        )
        self.switch_auto_shutdown.pack(side="left")
        self.switch_auto_shutdown.select()

        # Action Buttons Row
        actions_bar = ctk.CTkFrame(card_alerts, fg_color="transparent")
        actions_bar.pack(fill="x", padx=16, pady=(0, 14))

        self.btn_save_alerts = ctk.CTkButton(
            actions_bar,
            text="💾 Save Alert Configuration",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#059669",
            hover_color="#047857",
            command=self._on_save_alert_config_clicked,
            width=190,
        )
        self.btn_save_alerts.pack(side="left")

        self.btn_test_email = ctk.CTkButton(
            actions_bar,
            text="📨 Send Test Email",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#0284c7",
            hover_color="#0369a1",
            command=lambda: self._on_remote_test_alert_clicked("email"),
            width=130,
        )
        self.btn_test_email.pack(side="left", padx=8)

        self.btn_test_sms = ctk.CTkButton(
            actions_bar,
            text="📱 Send Test SMS",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#0284c7",
            hover_color="#0369a1",
            command=lambda: self._on_remote_test_alert_clicked("sms"),
            width=130,
        )
        self.btn_test_sms.pack(side="left")

        self.btn_test_all = ctk.CTkButton(
            actions_bar,
            text="🧪 Test Both (Email + SMS)",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#7c3aed",
            hover_color="#6d28d9",
            command=lambda: self._on_remote_test_alert_clicked("all"),
            width=175,
        )
        self.btn_test_all.pack(side="left", padx=8)

        # ---------------- Section 2: Website User Registrations Monitor ----------------
        card_reg = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_reg.pack(fill="x", padx=4, pady=8)

        reg_top = ctk.CTkFrame(card_reg, fg_color="transparent")
        reg_top.pack(fill="x", padx=16, pady=(14, 6))

        ctk.CTkLabel(
            reg_top,
            text="🎮 WebApp Website Registrations Monitor",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#38bdf8",
        ).pack(side="left")

        self.lbl_reg_count_badge = ctk.CTkLabel(
            reg_top,
            text="👥 -- Registered Players",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#ffffff",
            fg_color="#0284c7",
            corner_radius=6,
            padx=10,
            pady=3,
        )
        self.lbl_reg_count_badge.pack(side="right")

        ctk.CTkLabel(
            card_reg,
            text="Real-time monitor of new player signups on WebApp. Every new registration dispatches an immediate notification email to admin@example.com, and the full roster can be exported/emailed below.",
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
        ).pack(anchor="w", padx=16, pady=(0, 10))

        reg_btn_bar = ctk.CTkFrame(card_reg, fg_color="transparent")
        reg_btn_bar.pack(fill="x", padx=16, pady=(0, 10))

        btn_send_summary = ctk.CTkButton(
            reg_btn_bar,
            text="📋 Email Registrations Summary Now",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#0284c7",
            hover_color="#0369a1",
            command=self._on_send_registrations_summary_clicked,
            width=250,
        )
        btn_send_summary.pack(side="left")

        btn_refresh_users = ctk.CTkButton(
            reg_btn_bar,
            text="🔄 Refresh Players Roster",
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#334155",
            hover_color="#475569",
            command=self._fetch_registrations_async,
            width=170,
        )
        btn_refresh_users.pack(side="left", padx=8)

        # Users table container
        self.frame_registered_users = ctk.CTkFrame(card_reg, fg_color="#0f172a", corner_radius=8)
        self.frame_registered_users.pack(fill="x", padx=16, pady=(0, 14))

    def _on_toggle_pw_visibility(self):
        curr = self.entry_smtp_pass.cget("show")
        if curr == "*":
            self.entry_smtp_pass.configure(show="")
            self.btn_toggle_pw.configure(text="🔒")
        else:
            self.entry_smtp_pass.configure(show="*")
            self.btn_toggle_pw.configure(text="👁️")

    def _fetch_alert_config_async(self):
        if not self._begin_endpoint_request("alert_config"):
            return

        def _worker():
            try:
                cfg = self.remote_ops.get_alert_config()
                if cfg:
                    self._enqueue_ui_callback(lambda c=cfg: self._apply_alert_config(c))
            except Exception:
                pass
            finally:
                self._end_endpoint_request("alert_config")

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            self._end_endpoint_request("alert_config")
            raise

    @staticmethod
    def _format_sms_gateways(sms_gateways: Any) -> str:
        """Format server sms_gateways list into a 10-digit number or comma-separated gateways."""
        if not isinstance(sms_gateways, list):
            return ""

        cleaned = [g.strip() for g in sms_gateways if isinstance(g, str) and g.strip()]
        if not cleaned:
            return ""

        default_domains = {"vtext.com", "mypixmessages.com"}
        parsed_numbers = set()
        parsed_domains = set()
        all_match_default = True

        for addr in cleaned:
            local, sep, domain = addr.partition("@")
            domain_lower = domain.lower()
            if (
                sep == "@"
                and len(local) == 10
                and local.isascii()
                and local.isdigit()
                and domain_lower in default_domains
            ):
                parsed_numbers.add(local)
                parsed_domains.add(domain_lower)
            else:
                all_match_default = False
                break

        if (
            all_match_default
            and len(parsed_numbers) == 1
            and parsed_domains == default_domains
        ):
            digits = next(iter(parsed_numbers))
            return f"{digits[:3]}-{digits[3:6]}-{digits[6:]}"

        return ", ".join(cleaned)

    @staticmethod
    def _parse_sms_gateways(raw_value: str) -> List[str]:
        """Parse SMS entry text into a list of gateway email addresses."""
        text = (raw_value or "").strip()
        if not text:
            return []

        if "@" in text:
            parts = [p.strip() for p in text.split(",") if p.strip()]
            if not parts:
                raise ValueError("Please enter valid comma-separated SMS gateway email addresses.")

            gateways: List[str] = []
            for part in parts:
                local, sep, domain = part.partition("@")
                if (
                    sep != "@"
                    or not local
                    or not domain
                    or "@" in domain
                    or any(ch.isspace() for ch in part)
                    or "." not in domain
                    or domain.startswith(".")
                    or domain.endswith(".")
                    or ".." in domain
                ):
                    raise ValueError(
                        f"Invalid SMS gateway address: '{part}'. "
                        "Use a 10-digit phone number or comma-separated gateway emails."
                    )
                if part not in gateways:
                    gateways.append(part)
            return gateways

        digits = text.translate(str.maketrans("", "", " \t\n\r-()."))
        if len(digits) == 10 and digits.isascii() and digits.isdigit():
            return [f"{digits}@vtext.com", f"{digits}@mypixmessages.com"]

        raise ValueError(
            "Invalid SMS recipient. Enter a 10-digit phone number (e.g. 555-010-0000), "
            "comma-separated gateway email addresses, or leave blank to disable SMS alerts."
        )

    def _apply_alert_config(self, cfg: Dict[str, Any]):
        if hasattr(self, "entry_alert_email"):
            mail = cfg.get("alert_email", "")
            current_email = self.entry_alert_email.get()
            email_modified = (
                self._last_applied_alert_email is not None
                and current_email != self._last_applied_alert_email
            )
            if (
                mail
                and not self._alert_email_dirty
                and not email_modified
                and not self._is_widget_focused(self.entry_alert_email)
            ):
                self.entry_alert_email.delete(0, "end")
                self.entry_alert_email.insert(0, mail)
                self._last_applied_alert_email = mail

        if hasattr(self, "entry_alert_sms"):
            formatted_sms = self._format_sms_gateways(cfg.get("sms_gateways", []))
            self.entry_alert_sms.delete(0, "end")
            if formatted_sms:
                self.entry_alert_sms.insert(0, formatted_sms)

        if hasattr(self, "switch_auto_shutdown"):
            auto_sd = bool(cfg.get("auto_shutdown_on_critical", True))
            current_sd = bool(self.switch_auto_shutdown.get())
            sd_modified = (
                self._last_applied_auto_shutdown is not None
                and current_sd != self._last_applied_auto_shutdown
            )
            if (
                not self._alert_auto_shutdown_dirty
                and not sd_modified
                and not self._is_widget_focused(self.switch_auto_shutdown)
            ):
                if auto_sd:
                    self.switch_auto_shutdown.select()
                else:
                    self.switch_auto_shutdown.deselect()
                self._last_applied_auto_shutdown = auto_sd

        if hasattr(self, "lbl_pw_status"):
            has_pw = cfg.get("has_smtp_pass", False)
            masked = cfg.get("smtp_pass_masked", "")
            if has_pw:
                self.lbl_pw_status.configure(
                    text=f"🔑 Configured ({masked})",
                    text_color="#4ade80",
                )
            else:
                self.lbl_pw_status.configure(
                    text="⚠️ Not Set (Password needed for email/SMS)",
                    text_color="#fb923c",
                )

    def _fetch_registrations_async(self):
        if not self._begin_endpoint_request("registrations"):
            return

        def _worker():
            try:
                users = self.remote_ops.get_registered_users()
                if users is not None:
                    self._enqueue_ui_callback(lambda u=users: self._apply_registered_users(u))
            except Exception:
                pass
            finally:
                self._end_endpoint_request("registrations")

        try:
            threading.Thread(target=_worker, daemon=True).start()
        except Exception:
            self._end_endpoint_request("registrations")
            raise

    def _apply_registered_users(self, users: List[Dict[str, Any]]):
        if hasattr(self, "lbl_reg_count_badge"):
            self.lbl_reg_count_badge.configure(text=f"👥 {len(users)} Registered Players")

        if not hasattr(self, "frame_registered_users"):
            return

        users_snapshot = self._serialize_snapshot(users)
        if self._list_snapshots.get("frame_registered_users") == users_snapshot:
            return
        self._list_snapshots["frame_registered_users"] = users_snapshot

        scroll_container = getattr(self, "scroll_alerts_outer", self.frame_registered_users)
        users_y = self._get_scroll_yview(scroll_container)

        for w in self.frame_registered_users.winfo_children():
            w.destroy()

        if not users:
            ctk.CTkLabel(
                self.frame_registered_users,
                text="No registered users found in database.",
                font=ctk.CTkFont(size=12),
                text_color="#94a3b8",
            ).pack(anchor="w", padx=12, pady=10)
            self._restore_scroll_yview(scroll_container, users_y)
            return

        # Header row
        hdr = ctk.CTkFrame(self.frame_registered_users, fg_color="#1e293b", corner_radius=6)
        hdr.pack(fill="x", padx=6, pady=(6, 4))

        ctk.CTkLabel(hdr, text="ID", width=40, font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(side="left", padx=4)
        ctk.CTkLabel(hdr, text="Gamertag", width=140, anchor="w", font=ctk.CTkFont(size=11, weight="bold"), text_color="#38bdf8").pack(side="left", padx=6)
        ctk.CTkLabel(hdr, text="Real Name", width=160, anchor="w", font=ctk.CTkFont(size=11, weight="bold"), text_color="#cbd5e1").pack(side="left", padx=6)
        ctk.CTkLabel(hdr, text="Email Address", width=220, anchor="w", font=ctk.CTkFont(size=11, weight="bold"), text_color="#cbd5e1").pack(side="left", padx=6)
        ctk.CTkLabel(hdr, text="Registration Date (UTC)", width=180, anchor="w", font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(side="left", padx=6)

        for u in users:
            row = ctk.CTkFrame(self.frame_registered_users, fg_color="transparent")
            row.pack(fill="x", padx=6, pady=2)

            uid = u.get("id", "")
            gt = u.get("gamertag", "")
            rn = u.get("real_name", "")
            em = u.get("email", "")
            ca = u.get("created_at", "")

            ctk.CTkLabel(row, text=f"#{uid}", width=40, font=ctk.CTkFont(size=11, weight="bold"), text_color="#94a3b8").pack(side="left", padx=4)
            ctk.CTkLabel(row, text=gt, width=140, anchor="w", font=ctk.CTkFont(size=12, weight="bold"), text_color="#38bdf8").pack(side="left", padx=6)
            ctk.CTkLabel(row, text=rn, width=160, anchor="w", font=ctk.CTkFont(size=12), text_color="#f8fafc").pack(side="left", padx=6)
            ctk.CTkLabel(row, text=em, width=220, anchor="w", font=ctk.CTkFont(size=12), text_color="#60a5fa").pack(side="left", padx=6)
            ctk.CTkLabel(row, text=ca, width=180, anchor="w", font=ctk.CTkFont(size=11), text_color="#94a3b8").pack(side="left", padx=6)

        self._restore_scroll_yview(scroll_container, users_y)

    def _on_save_alert_config_clicked(self):
        email = self.entry_alert_email.get().strip()
        sms_raw = self.entry_alert_sms.get() if hasattr(self, "entry_alert_sms") else ""
        pw = self.entry_smtp_pass.get().strip()
        auto_sd = bool(self.switch_auto_shutdown.get())

        try:
            sms_gateways = self._parse_sms_gateways(sms_raw)
        except ValueError as exc:
            messagebox.showerror("Invalid SMS Configuration", str(exc))
            return

        payload = {
            "alert_email": email,
            "registration_email": email,
            "sms_gateways": sms_gateways,
            "auto_shutdown_on_critical": auto_sd,
        }
        if pw:
            payload["smtp_pass"] = pw

        self.btn_save_alerts.configure(state="disabled", text="Saving...")

        def _async():
            ok, msg = self.remote_ops.update_alert_config(payload)
            def _done():
                self.btn_save_alerts.configure(state="normal", text="💾 Save Alert Configuration")
                if ok:
                    if self.entry_alert_email.get().strip() == email:
                        self._alert_email_dirty = False
                        self._last_applied_alert_email = None
                    if bool(self.switch_auto_shutdown.get()) == auto_sd:
                        self._alert_auto_shutdown_dirty = False
                        self._last_applied_auto_shutdown = None
                    self.entry_smtp_pass.delete(0, "end")
                    self.notifier.show_toast("Alert Config Saved", "Alert settings updated on Linux VPS.")
                    self._fetch_alert_config_async()
                    messagebox.showinfo("Configuration Saved", "Alert and lockdown configuration successfully updated on server.")
                else:
                    messagebox.showerror("Save Error", msg)
            self._enqueue_ui_callback(_done)

        threading.Thread(target=_async, daemon=True).start()

    def _on_remote_test_alert_clicked(self, test_type: str):
        label_map = {"email": "Email", "sms": "SMS", "all": "Email & SMS"}
        email_target = self.entry_alert_email.get().strip() if hasattr(self, "entry_alert_email") else ""
        sms_target = self.entry_alert_sms.get().strip() if hasattr(self, "entry_alert_sms") else ""
        self.btn_test_email.configure(state="disabled")
        self.btn_test_sms.configure(state="disabled")
        self.btn_test_all.configure(state="disabled")

        def _async():
            ok, res = self.remote_ops.test_alert(test_type)
            def _done():
                self.btn_test_email.configure(state="normal")
                self.btn_test_sms.configure(state="normal")
                self.btn_test_all.configure(state="normal")
                if ok:
                    msg = f"Test {label_map.get(test_type, 'Alert')} successfully transmitted!\n\n"
                    if "email" in res:
                        email_label = email_target or "configured email"
                        msg += f"• Email: {'✅ Sent to ' + email_label if res['email'] else '❌ Failed (Check App Password)'}\n"
                    if "sms" in res:
                        sms_label = sms_target or "configured SMS gateways"
                        msg += f"• SMS: {'✅ Sent to ' + sms_label if res['sms'] else '❌ Failed'}\n"
                    messagebox.showinfo("Test Results", msg)
                else:
                    err = res.get("error", "Unknown error")
                    messagebox.showerror("Test Failed", f"Failed to transmit test alert:\n\n{err}\n\nPlease verify that your Gmail App Password is saved.")
            self._enqueue_ui_callback(_done)

        threading.Thread(target=_async, daemon=True).start()

    def _on_send_registrations_summary_clicked(self):
        if messagebox.askyesno(
            "Send Registrations Summary",
            "Send an email summary of all existing registered users on WebApp to admin@example.com?"
        ):
            def _async():
                ok, msg = self.remote_ops.send_registrations_summary()
                if ok:
                    self.notifier.show_toast("Summary Sent", msg)
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showinfo("Summary Dispatched", m))
                else:
                    self._enqueue_ui_callback(lambda m=msg: messagebox.showerror("Dispatch Error", m))
            threading.Thread(target=_async, daemon=True).start()


    # ---------------- Server Actions & Reboot Tab ----------------

    def _build_actions_tab(self):
        outer = ctk.CTkScrollableFrame(self.tab_actions, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=6, pady=6)

        # Section 1: Server Operating System Reboot Card with Detailed Impact
        card_reboot = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_reboot.pack(fill="x", padx=10, pady=8)

        top_reboot_row = ctk.CTkFrame(card_reboot, fg_color="transparent")
        top_reboot_row.pack(fill="x", padx=16, pady=(14, 4))

        ctk.CTkLabel(
            top_reboot_row,
            text="🔄 Full Operating System Reboot",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#f87171",
        ).pack(side="left")

        ctk.CTkLabel(
            top_reboot_row,
            text="⏱️ Downtime: ~30 to 45 Seconds",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#ffffff",
            fg_color="#dc2626",
            corner_radius=6,
            padx=10,
            pady=3,
        ).pack(side="right")

        # In-card impact breakdown
        impact_box_reboot = ctk.CTkFrame(card_reboot, fg_color="#0f172a", corner_radius=8)
        impact_box_reboot.pack(fill="x", padx=16, pady=(6, 10))

        ctk.CTkLabel(
            impact_box_reboot,
            text="🔴 WHAT WILL BE DISRUPTED & DISCONNECTED:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#f87171",
        ).pack(anchor="w", padx=12, pady=(8, 2))

        reboot_bullet_text = (
            "• 🎮 Palworld Game Server (ports 15636-15637): All active players will be disconnected immediately!\n"
            "• 🌐 Web Applications: example.com, webapp, apptwo, and rpg will go completely offline.\n"
            "• 💻 SSH & Terminal: All active shell sessions and remote terminals will be severed.\n"
            "• 🗄️ Databases & Daemons: mariadb, wings.service, pelican-queue, and voice sync daemons will stop.\n"
            "• 🛡️ Sentinel Guard: Outage alarms are muted during reboot. Fast 3s recovery polling will detect return."
        )
        ctk.CTkLabel(
            impact_box_reboot,
            text=reboot_bullet_text,
            font=ctk.CTkFont(size=11),
            text_color="#cbd5e1",
            justify="left",
            anchor="w",
        ).pack(anchor="w", padx=12, pady=(0, 8))

        btn_reboot_action = ctk.CTkButton(
            card_reboot,
            text="⚠️ REBOOT SERVER (Full OS)",
            font=ctk.CTkFont(weight="bold"),
            fg_color="#dc2626",
            hover_color="#991b1b",
            height=38,
            width=220,
            command=self.prompt_server_reboot,
        )
        btn_reboot_action.pack(anchor="w", padx=16, pady=(0, 14))

        # Section 2: Service-Level Restarts with Detailed Impact
        card_services = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_services.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(
            card_services,
            text="⚡ Service-Level Restarts (Zero OS Downtime)",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#f8fafc",
        ).pack(anchor="w", padx=16, pady=(14, 4))

        # Sub-Card: Web Stack
        sub_web = ctk.CTkFrame(card_services, fg_color="#0f172a", corner_radius=8)
        sub_web.pack(fill="x", padx=16, pady=6)

        sub_web_header = ctk.CTkFrame(sub_web, fg_color="transparent")
        sub_web_header.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(
            sub_web_header,
            text="🌐 Caddy Web Server & PHP 8.3-FPM",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
        ).pack(side="left")
        ctk.CTkLabel(
            sub_web_header,
            text="⏱️ Downtime: ~1 to 2s",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#ffffff",
            fg_color="#0284c7",
            corner_radius=4,
            padx=8,
            pady=2,
        ).pack(side="right")

        web_desc = (
            "• 🟡 Disrupted: In-flight HTTP requests to example.com, webapp, apptwo, or rpg may blip for 1-2s.\n"
            "• 🟢 100% SAFE: Palworld Game Server & active players are NOT affected! SSH & MariaDB stay running."
        )
        ctk.CTkLabel(
            sub_web,
            text=web_desc,
            font=ctk.CTkFont(size=11),
            text_color="#cbd5e1",
            justify="left",
            anchor="w",
        ).pack(anchor="w", padx=12, pady=(0, 6))

        btn_web = ctk.CTkButton(
            sub_web,
            text="🌐 Restart Web Stack",
            font=ctk.CTkFont(weight="bold"),
            fg_color="#0284c7",
            hover_color="#0369a1",
            height=32,
            width=160,
            command=self.prompt_restart_web,
        )
        btn_web.pack(anchor="w", padx=12, pady=(0, 10))

        # Sub-Card: MariaDB
        sub_db = ctk.CTkFrame(card_services, fg_color="#0f172a", corner_radius=8)
        sub_db.pack(fill="x", padx=16, pady=(6, 14))

        sub_db_header = ctk.CTkFrame(sub_db, fg_color="transparent")
        sub_db_header.pack(fill="x", padx=12, pady=(10, 4))
        ctk.CTkLabel(
            sub_db_header,
            text="🗄️ MariaDB Database Server (10.11)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#2dd4bf",
        ).pack(side="left")
        ctk.CTkLabel(
            sub_db_header,
            text="⏱️ Downtime: ~2 to 4s",
            font=ctk.CTkFont(size=11, weight="bold"),
            text_color="#ffffff",
            fg_color="#0d9488",
            corner_radius=4,
            padx=8,
            pady=2,
        ).pack(side="right")

        db_desc = (
            "• 🟡 Disrupted: SQL connections to webapp and pelican databases pause for 2-4s. Logins/saves will retry.\n"
            "• 🟢 100% SAFE: Palworld Game Server is NOT affected (uses in-memory & .sav files)! SSH stays live."
        )
        ctk.CTkLabel(
            sub_db,
            text=db_desc,
            font=ctk.CTkFont(size=11),
            text_color="#cbd5e1",
            justify="left",
            anchor="w",
        ).pack(anchor="w", padx=12, pady=(0, 6))

        btn_db = ctk.CTkButton(
            sub_db,
            text="🗄️ Restart MariaDB Database",
            font=ctk.CTkFont(weight="bold"),
            fg_color="#0d9488",
            hover_color="#0f766e",
            height=32,
            width=190,
            command=self.prompt_restart_db,
        )
        btn_db.pack(anchor="w", padx=12, pady=(0, 10))

        # Section 3: Live Server Diagnostics & Telemetry
        card_telemetry = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_telemetry.pack(fill="x", padx=10, pady=8)

        telem_header = ctk.CTkFrame(card_telemetry, fg_color="transparent")
        telem_header.pack(fill="x", padx=16, pady=(14, 8))

        ctk.CTkLabel(
            telem_header,
            text="📊 Live Server Hardware Metrics",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#f8fafc",
        ).pack(side="left")

        btn_refresh_diag = ctk.CTkButton(
            telem_header,
            text="🔄 Refresh Metrics",
            width=120,
            command=self._fetch_telemetry_async,
            fg_color="#334155",
            hover_color="#475569",
        )
        btn_refresh_diag.pack(side="right")

        grid_frame = ctk.CTkFrame(card_telemetry, fg_color="transparent")
        grid_frame.pack(fill="x", padx=16, pady=(0, 14))

        self.lbl_diag_uptime = self._create_metric_box(grid_frame, "UPTIME", "--", 0, "cpu")
        self.lbl_diag_load = self._create_metric_box(grid_frame, "CPU LOAD (1/5/15m)", "--", 1, "cpu")
        self.lbl_diag_ram = self._create_metric_box(grid_frame, "RAM USAGE", "--", 2, "ram")
        self.lbl_diag_disk = self._create_metric_box(grid_frame, "ROOT DISK (/)", "--", 3, "disk")

        # Section 4: Quick Command Terminal
        card_cmd = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card_cmd.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(
            card_cmd,
            text="💻 Remote SSH Quick Command Runner",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#f8fafc",
        ).pack(anchor="w", padx=16, pady=(14, 6))

        cmd_input_row = ctk.CTkFrame(card_cmd, fg_color="transparent")
        cmd_input_row.pack(fill="x", padx=16, pady=(0, 8))

        self.entry_cmd = ctk.CTkEntry(
            cmd_input_row,
            placeholder_text="Enter bash command (e.g. systemctl status caddy, free -m, journalctl -n 20)...",
            height=34,
        )
        self.entry_cmd.pack(side="left", fill="x", expand=True, padx=(0, 8))
        self.entry_cmd.bind("<Return>", lambda e: self._execute_quick_command())

        btn_run_cmd = ctk.CTkButton(
            cmd_input_row,
            text="▶ Run",
            width=80,
            command=self._execute_quick_command,
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold"),
        )
        btn_run_cmd.pack(side="right")

        self.txt_cmd_out = ctk.CTkTextbox(
            card_cmd,
            height=130,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#0f172a",
            text_color="#e2e8f0",
        )
        self.txt_cmd_out.pack(fill="x", padx=16, pady=(0, 14))

    def _create_metric_box(self, parent, title: str, default_val: str, col: int, res_type: Optional[str] = None) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color="#0f172a", corner_radius=8, cursor="hand2" if res_type else "arrow")
        box.pack(side="left", fill="both", expand=True, padx=4, pady=4)

        top_row = ctk.CTkFrame(box, fg_color="transparent")
        top_row.pack(fill="x", padx=10, pady=(8, 2))

        ctk.CTkLabel(
            top_row,
            text=title,
            font=ctk.CTkFont(size=10, weight="bold"),
            text_color="#94a3b8",
        ).pack(side="left")

        if res_type:
            ctk.CTkLabel(
                top_row,
                text="🔍 Breakdown",
                font=ctk.CTkFont(size=8, weight="bold"),
                text_color="#38bdf8",
            ).pack(side="right")

        val_lbl = ctk.CTkLabel(
            box,
            text=default_val,
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
        )
        val_lbl.pack(anchor="w", padx=10, pady=(0, 8))

        if res_type:
            def _click(e=None):
                self._open_resource_dialog(res_type)

            for w in (box, top_row, val_lbl):
                w.bind("<Button-1>", _click)

            box.bind("<Enter>", lambda e: box.configure(fg_color="#1e293b"))
            box.bind("<Leave>", lambda e: box.configure(fg_color="#0f172a"))

        return val_lbl

    def _open_resource_dialog(self, res_type: str = "cpu"):
        """Opens the forensic breakdown modal for CPU, RAM, or Disk consumption."""
        try:
            ResourceBreakdownDialog(self, res_type=res_type, remote_ops=self.remote_ops)
        except Exception as e:
            messagebox.showerror("Inspector Error", f"Failed to open resource inspector: {e}")

    def _build_incidents_tab(self):
        toolbar = ctk.CTkFrame(self.tab_incidents, fg_color="transparent")
        toolbar.pack(fill="x", padx=10, pady=(8, 4))

        lbl_desc = ctk.CTkLabel(
            toolbar,
            text="Event & Outage History (Chronological)",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#94a3b8",
        )
        lbl_desc.pack(side="left")

        btn_copy = ctk.CTkButton(
            toolbar,
            text="📋 Copy Logs",
            width=90,
            command=self._copy_incident_logs,
            fg_color="#334155",
            hover_color="#475569",
        )
        btn_copy.pack(side="right", padx=4)

        btn_clear = ctk.CTkButton(
            toolbar,
            text="🗑️ Clear Logs",
            width=90,
            command=self._clear_incident_logs,
            fg_color="#334155",
            hover_color="#475569",
        )
        btn_clear.pack(side="right", padx=4)

        self.txt_incidents = ctk.CTkTextbox(
            self.tab_incidents,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#0f172a",
            text_color="#e2e8f0",
            wrap="word",
        )
        self.txt_incidents.pack(fill="both", expand=True, padx=10, pady=8)

        for inc in self.notifier.incidents:
            self._append_incident_to_textbox(inc)

    def _build_manage_tab(self):
        outer = ctk.CTkScrollableFrame(self.tab_manage, fg_color="transparent")
        outer.pack(fill="both", expand=True, padx=6, pady=6)

        add_box = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        add_box.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(
            add_box,
            text="➕ Add New Monitor Endpoint",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#f8fafc",
        ).pack(anchor="w", padx=16, pady=(12, 8))

        row1 = ctk.CTkFrame(add_box, fg_color="transparent")
        row1.pack(fill="x", padx=16, pady=4)

        ctk.CTkLabel(
            row1, text="Name:", width=80, anchor="w", text_color="#94a3b8"
        ).pack(side="left")
        self.entry_name = ctk.CTkEntry(
            row1, placeholder_text="e.g. WebApp API", width=320
        )
        self.entry_name.pack(side="left", padx=6)

        ctk.CTkLabel(
            row1, text="Type:", width=60, anchor="w", text_color="#94a3b8"
        ).pack(side="left", padx=(10, 0))
        self.combo_type = ctk.CTkComboBox(
            row1,
            values=["http", "tcp", "ping"],
            width=100,
            command=self._on_type_changed,
        )
        self.combo_type.set("http")
        self.combo_type.pack(side="left", padx=6)

        row2 = ctk.CTkFrame(add_box, fg_color="transparent")
        row2.pack(fill="x", padx=16, pady=4)

        self.lbl_target = ctk.CTkLabel(
            row2,
            text="URL / Host:",
            width=80,
            anchor="w",
            text_color="#94a3b8",
        )
        self.lbl_target.pack(side="left")
        self.entry_target = ctk.CTkEntry(
            row2,
            placeholder_text="https://example.com or 192.0.2.10",
            width=320,
        )
        self.entry_target.pack(side="left", padx=6)

        self.lbl_port = ctk.CTkLabel(
            row2, text="Port:", width=60, anchor="w", text_color="#94a3b8"
        )
        self.entry_port = ctk.CTkEntry(
            row2, placeholder_text="80 / 443 / 22", width=100
        )

        row3 = ctk.CTkFrame(add_box, fg_color="transparent")
        row3.pack(fill="x", padx=16, pady=(6, 14))

        btn_add = ctk.CTkButton(
            row3,
            text="Add Monitor",
            fg_color="#10b981",
            hover_color="#059669",
            command=self._on_add_monitor_clicked,
            font=ctk.CTkFont(weight="bold"),
            width=120,
        )
        btn_add.pack(side="left", padx=86)

        ctk.CTkLabel(
            outer,
            text="📋 Configured Monitors",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#f8fafc",
        ).pack(anchor="w", padx=14, pady=(16, 6))

        self.frame_monitors_list = ctk.CTkFrame(outer, fg_color="transparent")
        self.frame_monitors_list.pack(fill="x", padx=10, pady=4)

        self._refresh_manage_monitors_list()

    def _build_settings_tab(self):
        outer = ctk.CTkScrollableFrame(
            self.tab_settings, fg_color="transparent"
        )
        outer.pack(fill="both", expand=True, padx=12, pady=10)

        card = ctk.CTkFrame(outer, fg_color="#1e293b", corner_radius=10)
        card.pack(fill="x", padx=10, pady=8)

        ctk.CTkLabel(
            card,
            text="⚙️ Alert & Engine Preferences",
            font=ctk.CTkFont(size=16, weight="bold"),
            text_color="#f8fafc",
        ).pack(anchor="w", padx=20, pady=(16, 12))

        # Check interval
        row_interval = ctk.CTkFrame(card, fg_color="transparent")
        row_interval.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(
            row_interval,
            text="Check Interval:",
            font=ctk.CTkFont(weight="bold"),
            width=200,
            anchor="w",
        ).pack(side="left")
        self.combo_interval = ctk.CTkComboBox(
            row_interval,
            values=[
                "10 seconds",
                "15 seconds",
                "30 seconds",
                "60 seconds",
                "2 minutes",
                "5 minutes",
            ],
            width=150,
        )
        curr_int = self.config_manager.get("check_interval", 30)
        curr_str = (
            f"{curr_int} seconds"
            if curr_int < 60
            else f"{curr_int // 60} minutes"
        )
        self.combo_interval.set(curr_str)
        self.combo_interval.pack(side="left")

        # Failure threshold
        row_thresh = ctk.CTkFrame(card, fg_color="transparent")
        row_thresh.pack(fill="x", padx=20, pady=8)
        ctk.CTkLabel(
            row_thresh,
            text="Failure Threshold (Alert after):",
            font=ctk.CTkFont(weight="bold"),
            width=200,
            anchor="w",
        ).pack(side="left")
        self.combo_threshold = ctk.CTkComboBox(
            row_thresh,
            values=[
                "1 failure (Immediate)",
                "2 consecutive failures (Recommended)",
                "3 consecutive failures",
            ],
            width=260,
        )
        cur_th = self.config_manager.get("failure_threshold", 2)
        if cur_th == 1:
            self.combo_threshold.set("1 failure (Immediate)")
        elif cur_th == 3:
            self.combo_threshold.set("3 consecutive failures")
        else:
            self.combo_threshold.set("2 consecutive failures (Recommended)")
        self.combo_threshold.pack(side="left")

        # Toggles
        self.switch_toast = ctk.CTkSwitch(
            card,
            text="Show Windows Desktop Toast Notifications",
            font=ctk.CTkFont(weight="bold"),
        )
        if self.config_manager.get("toast_notifications", True):
            self.switch_toast.select()
        self.switch_toast.pack(anchor="w", padx=20, pady=10)

        self.switch_sound = ctk.CTkSwitch(
            card,
            text="Play Audio Alert Chimes on Outage & Recovery",
            font=ctk.CTkFont(weight="bold"),
        )
        if self.config_manager.get("sound_alerts", True):
            self.switch_sound.select()
        self.switch_sound.pack(anchor="w", padx=20, pady=10)

        self.switch_minimize = ctk.CTkSwitch(
            card,
            text="Minimize to System Tray on Close (Keeps monitoring in background)",
            font=ctk.CTkFont(weight="bold"),
        )
        if self.config_manager.get("minimize_to_tray", True):
            self.switch_minimize.select()
        self.switch_minimize.pack(anchor="w", padx=20, pady=10)

        self.switch_autostart = ctk.CTkSwitch(
            card,
            text="Start Automatically on Windows Boot",
            font=ctk.CTkFont(weight="bold"),
            command=self._on_autostart_toggled,
        )
        if self.config_manager.get("start_with_windows", False):
            self.switch_autostart.select()
        self.switch_autostart.pack(anchor="w", padx=20, pady=10)

        # Save button
        btn_save = ctk.CTkButton(
            card,
            text="💾 Save Settings",
            fg_color="#0284c7",
            hover_color="#0369a1",
            font=ctk.CTkFont(weight="bold"),
            width=160,
            command=self._on_save_settings_clicked,
        )
        btn_save.pack(anchor="w", padx=20, pady=(16, 20))

    def _build_footer(self):
        self.footer = ctk.CTkFrame(self, fg_color="transparent", height=24)
        self.footer.pack(fill="x", side="bottom", padx=16, pady=(0, 8))

        lbl_foot = ctk.CTkLabel(
            self.footer,
            text="Server Status Monitor & Control Center • Linux VPS Sentinel",
            font=ctk.CTkFont(size=11),
            text_color="#64748b",
        )
        lbl_foot.pack(side="left")

        self.lbl_last_checked = ctk.CTkLabel(
            self.footer,
            text="Last check: Pending...",
            font=ctk.CTkFont(size=11),
            text_color="#64748b",
        )
        self.lbl_last_checked.pack(side="right")

    # ---------------- Server Reboot & Remote Ops ----------------

    def prompt_server_reboot(self):
        """Displays a comprehensive impact-aware modal before triggering OS reboot."""
        self.show_window()

        affected_items = [
            (
                "🎮 Palworld Game Server (ports 15636-15637)",
                "Active players will be disconnected immediately! Container stops until Docker restarts."
            ),
            (
                "🌐 Web Platforms & APIs",
                "example.com, webapp, apptwo, and rpg will go completely offline and unreachable."
            ),
            (
                "💻 SSH & Remote Terminal Sessions",
                "All active SSH connections, remote terminals, and SFTP transfers will be severed."
            ),
            (
                "🗄️ Databases & Background Daemons",
                "mariadb closes, wings.service halts, pelican-queue halts, and voice sync daemons stop."
            ),
        ]

        safe_items = [
            (
                "None (Full Hardware / OS Reset)",
                "This is a complete operating system restart. All 29 system services will temporarily shut down."
            )
        ]

        sentinel_info = [
            "False-alarm outage sirens and warning beeps are muted during the expected reboot window.",
            "Monitor switches to fast 3-second recovery polling to watch for SSH and Ping to return.",
            "Plays an uplifting recovery chime and fires a desktop notification the second the server is online.",
            "Calculates total reboot time and logs the recovery event in your Incident History.",
        ]

        ImpactConfirmationDialog(
            parent=self,
            title="⚠️ Confirm Full Operating System Reboot",
            header_text="⚠️ FULL OPERATING SYSTEM REBOOT",
            header_color="#f87171",
            downtime_text="Estimated Downtime: ~30 to 45 Seconds",
            affected_items=affected_items,
            safe_items=safe_items,
            sentinel_info=sentinel_info,
            action_btn_text="⚠️ Yes, Proceed with Full Reboot",
            action_btn_color="#dc2626",
            on_confirm=self._execute_reboot,
        )

    def _execute_reboot(self):
        self.btn_reboot.configure(text="⏳ Rebooting...", state="disabled")
        self.badge_status.configure(
            text="🔄 REBOOT IN PROGRESS (Awaiting server recovery...)",
            fg_color="#d97706",
            text_color="#ffffff",
        )
        self.notifier.log_incident(
            "INFO", "Server Reboot", "User initiated remote operating system reboot."
        )
        self.notifier.show_toast(
            "🔄 Server Reboot Dispatched",
            "Reboot signal sent to Linux VPS. Waiting for server to restart...",
        )
        self.monitor_engine.start_reboot_sequence()

        def _async_send():
            ok, msg = self.remote_ops.reboot_server()
            if not ok:
                self._enqueue_ui_callback(
                    lambda m=msg: messagebox.showerror(
                        "Reboot Failed", f"Failed to send reboot command: {m}"
                    )
                )
                self._enqueue_ui_callback(
                    lambda: self.monitor_engine.cancel_reboot_sequence()
                )
                self._enqueue_ui_callback(
                    lambda: self.btn_reboot.configure(
                        text="🔄 Reboot Server", state="normal"
                    )
                )
            else:
                self._enqueue_ui_callback(
                    lambda: self.btn_reboot.configure(
                        text="🔄 Reboot Server", state="normal"
                    )
                )

        threading.Thread(target=_async_send, daemon=True).start()

    def prompt_restart_web(self):
        """Displays an impact confirmation modal before restarting Caddy and PHP-FPM."""
        self.show_window()

        affected_items = [
            (
                "🌐 In-Flight Web Requests",
                "Visitors loading example.com, webapp, apptwo, or rpg during the 1-2s blip may see a brief error."
            ),
        ]

        safe_items = [
            (
                "🎮 Palworld Game Server & Players",
                "100% SAFE. Active players will NOT be disconnected! Game stays running."
            ),
            (
                "💻 SSH & Terminal Connections",
                "100% SAFE. Your terminal sessions remain connected with zero disruption."
            ),
            (
                "🗄️ MariaDB Database",
                "100% SAFE. Database tables and background queries continue running untouched."
            ),
            (
                "🔄 Background Services",
                "Wings daemon, Pelican queue, and voice sync daemons remain live."
            ),
        ]

        sentinel_info = [
            "Caddy gracefully recycles worker processes and re-reads config files.",
            "PHP 8.3-FPM resets execution threads.",
            "Health checks run immediately to verify recovery.",
        ]

        ImpactConfirmationDialog(
            parent=self,
            title="⚡ Confirm Web Stack Restart",
            header_text="⚡ RESTART WEB STACK (Caddy + PHP-FPM)",
            header_color="#38bdf8",
            downtime_text="Estimated Downtime: ~1 to 2 Seconds",
            affected_items=affected_items,
            safe_items=safe_items,
            sentinel_info=sentinel_info,
            action_btn_text="⚡ Yes, Restart Web Stack",
            action_btn_color="#0284c7",
            on_confirm=self._execute_restart_web,
        )

    def _execute_restart_web(self):
        def _async_restart():
            ok, msg = self.remote_ops.restart_web_stack()
            self.notifier.log_incident(
                "INFO" if ok else "ALERT", "Web Stack Restart", msg
            )
            if ok:
                self.notifier.show_toast(
                    "Web Stack Restarted",
                    "Caddy and PHP 8.3-FPM were restarted successfully in 1s.",
                )
                self._enqueue_ui_callback(
                    lambda: self.monitor_engine.trigger_check_now()
                )
            else:
                self._enqueue_ui_callback(
                    lambda m=msg: messagebox.showerror("Restart Error", m)
                )

        threading.Thread(target=_async_restart, daemon=True).start()

    def prompt_restart_db(self):
        """Displays an impact confirmation modal before restarting MariaDB."""
        self.show_window()

        affected_items = [
            (
                "🗄️ Active Database Queries",
                "SQL queries running against 'webapp' and 'pelican' databases will drop for 2-4 seconds."
            ),
            (
                "👥 Player Logins & Match Saves",
                "Users attempting to log into WebApp or Pelican Panel during those 3s will need to retry."
            ),
        ]

        safe_items = [
            (
                "🎮 Palworld Game Server & Players",
                "100% SAFE. Palworld uses in-memory states and local .sav files, NOT MariaDB."
            ),
            (
                "💻 SSH & Terminal Connections",
                "100% SAFE. Terminal sessions remain connected."
            ),
            (
                "🌐 Static Web Pages",
                "HTML, CSS, images, and static assets continue serving without interruption."
            ),
        ]

        sentinel_info = [
            "MariaDB cleanly flushes dirty InnoDB pages to NVMe storage and shuts down safely.",
            "Re-initializes buffer pools and accepts new connections automatically.",
            "Monitor runs health checks immediately upon restart.",
        ]

        ImpactConfirmationDialog(
            parent=self,
            title="🗄️ Confirm MariaDB Restart",
            header_text="🗄️ RESTART MARIADB DATABASE SERVER",
            header_color="#2dd4bf",
            downtime_text="Estimated Downtime: ~2 to 4 Seconds",
            affected_items=affected_items,
            safe_items=safe_items,
            sentinel_info=sentinel_info,
            action_btn_text="🗄️ Yes, Restart MariaDB",
            action_btn_color="#0d9488",
            on_confirm=self._execute_restart_db,
        )

    def _execute_restart_db(self):
        def _async_restart():
            ok, msg = self.remote_ops.restart_database()
            self.notifier.log_incident(
                "INFO" if ok else "ALERT", "MariaDB Restart", msg
            )
            if ok:
                self.notifier.show_toast(
                    "Database Restarted",
                    "MariaDB was restarted successfully.",
                )
                self._enqueue_ui_callback(
                    lambda: self.monitor_engine.trigger_check_now()
                )
            else:
                self._enqueue_ui_callback(
                    lambda m=msg: messagebox.showerror("Restart Error", m)
                )

        threading.Thread(target=_async_restart, daemon=True).start()

    def _fetch_telemetry_async(self):
        if not self._begin_endpoint_request("telemetry"):
            return

        def _fetch():
            try:
                stats = self.remote_ops.get_server_stats()
                if stats:
                    self._enqueue_ui_callback(lambda s=stats: self._apply_telemetry(s))
            except Exception:
                pass
            finally:
                self._end_endpoint_request("telemetry")

        try:
            threading.Thread(target=_fetch, daemon=True).start()
        except Exception:
            self._end_endpoint_request("telemetry")
            raise

    def _apply_telemetry(self, stats: Dict[str, str]):
        bans_cnt = self.threat_intel_cache.get("active_bans_count", "--")

        cpu_load1 = stats.get("load_1m") or stats.get("load", "--").split(",")[0].strip()
        cores = stats.get("cpu_cores", "8")
        cpu_pct = stats.get("cpu_pct", "--")
        ram_used = stats.get("ram_used", "--")
        ram_total = stats.get("ram_total", "--")
        ram_avail = stats.get("ram_avail", "--")
        ram_pct = stats.get("ram_pct", "--")
        disk_used = stats.get("disk_used", "--")
        disk_total = stats.get("disk_total", "--")
        disk_avail = stats.get("disk_avail", "--")
        disk_pct = stats.get("disk_pct", "--")

        # 1. Compact header bar status
        short_text = (
            f"⚡ CPU: {cpu_load1} ({cores} vCPUs • {cpu_pct})  •  "
            f"🧠 RAM: {ram_used}/{ram_total} ({ram_pct} • {ram_avail} avail)  •  "
            f"💾 Disk: {disk_used}/{disk_total} ({disk_pct} • {disk_avail} free)  •  "
            f"🛡️ Bans: {bans_cnt}"
        )
        self.lbl_telemetry.configure(text=short_text)

        # 2. Main Live Monitors Tab - Hardware Resource Cards
        if hasattr(self, "lbl_hw_cpu_val"):
            self.lbl_hw_cpu_val.configure(text=f"Load: {cpu_load1} ({cpu_pct} load)")
            self.lbl_hw_cpu_sub.configure(
                text=f"{cores} vCPUs • 1m: {cpu_load1} | 5m: {stats.get('load_5m', '--')} | 15m: {stats.get('load_15m', '--')}"
            )
            try:
                pct_num = float(cpu_pct.replace("%", "")) / 100.0
                self.prog_hw_cpu.set(min(1.0, max(0.0, pct_num)))
                self.prog_hw_cpu.configure(
                    progress_color="#ef4444" if pct_num > 0.85 else "#f59e0b" if pct_num > 0.65 else "#38bdf8"
                )
            except Exception:
                pass

        if hasattr(self, "lbl_hw_ram_val"):
            self.lbl_hw_ram_val.configure(text=f"{ram_used} / {ram_total} ({ram_pct})")
            self.lbl_hw_ram_sub.configure(
                text=f"{ram_avail} Available • {stats.get('ram_free', '--')} Free • {stats.get('ram_cache', '--')} Cache"
            )
            try:
                pct_num = float(ram_pct.replace("%", "")) / 100.0
                self.prog_hw_ram.set(min(1.0, max(0.0, pct_num)))
                self.prog_hw_ram.configure(
                    progress_color="#ef4444" if pct_num > 0.90 else "#f59e0b" if pct_num > 0.75 else "#a855f7"
                )
            except Exception:
                pass

        if hasattr(self, "lbl_hw_disk_val"):
            self.lbl_hw_disk_val.configure(text=f"{disk_used} / {disk_total} ({disk_pct})")
            self.lbl_hw_disk_sub.configure(
                text=f"{disk_avail} Free Available • /dev/sda1 (ext4)"
            )
            try:
                pct_num = float(disk_pct.replace("%", "")) / 100.0
                self.prog_hw_disk.set(min(1.0, max(0.0, pct_num)))
                self.prog_hw_disk.configure(
                    progress_color="#ef4444" if pct_num > 0.90 else "#f59e0b" if pct_num > 0.75 else "#10b981"
                )
            except Exception:
                pass

        if hasattr(self, "lbl_hw_sys_val"):
            self.lbl_hw_sys_val.configure(text=f"⏱️ {stats.get('uptime', '--')}")
            kernel_ver = stats.get("kernel", "Linux")
            conns = stats.get("connections", "--")
            self.lbl_hw_sys_sub.configure(
                text=f"{conns} Active TCP Conns • {bans_cnt} Bans • {kernel_ver}"
            )
            self.prog_hw_sys.set(1.0)
            self.prog_hw_sys.configure(progress_color="#10b981")

        # 3. Actions Tab - Diagnostic Boxes
        if hasattr(self, "lbl_diag_uptime"):
            self.lbl_diag_uptime.configure(text=stats.get("uptime", "--"))
            self.lbl_diag_load.configure(text=f"{stats.get('load', '--')} ({cores} cores)")
            ram_info = f"{ram_used} / {ram_total} ({ram_pct} • {ram_avail} avail)"
            self.lbl_diag_ram.configure(text=ram_info)
            disk_info = f"{disk_used} / {disk_total} ({disk_pct} • {disk_avail} free)"
            self.lbl_diag_disk.configure(text=disk_info)

    def _execute_quick_command(self):
        cmd = self.entry_cmd.get().strip()
        if not cmd:
            return
        self.txt_cmd_out.delete("1.0", "end")
        self.txt_cmd_out.insert("end", f"$ {cmd}\n[Executing over SSH...]\n")

        def _run():
            ok, output = self.remote_ops.run_ssh(cmd, timeout=12)
            self._enqueue_ui_callback(
                lambda c=cmd, o=ok, out=output: self._show_cmd_result(c, o, out)
            )

        threading.Thread(target=_run, daemon=True).start()

    def _show_cmd_result(self, cmd: str, ok: bool, output: str):
        self.txt_cmd_out.delete("1.0", "end")
        status_line = "✅ SUCCESS" if ok else "❌ FAILED / ERROR"
        self.txt_cmd_out.insert(
            "end", f"$ {cmd}\n[{status_line}]\n{output}\n"
        )

    # ---------------- UI Event Handlers ----------------

    def _on_type_changed(self, choice):
        if choice == "tcp":
            self.lbl_port.pack(side="left", padx=(10, 0))
            self.entry_port.pack(side="left", padx=6)
        else:
            self.lbl_port.pack_forget()
            self.entry_port.pack_forget()

    def _on_check_now_clicked(self):
        self.btn_refresh.configure(text="⏳ Checking...", state="disabled")
        self.monitor_engine.trigger_check_now()
        self._fetch_telemetry_async()
        self._fetch_threat_intel_async()
        self.after(
            1500,
            lambda: self.btn_refresh.configure(
                text="🔄 Check Now", state="normal"
            )
            if self._widget_alive()
            else None,
        )

    def _on_local_test_alert_clicked(self):
        self.notifier.test_alert()

    def _launch_ssh(self):
        try:
            cmd = ["wt.exe", "powershell", "-NoExit", "-Command", "ssh vps"]
            try:
                subprocess.Popen(cmd)
            except FileNotFoundError:
                subprocess.Popen(
                    [
                        "powershell.exe",
                        "-NoExit",
                        "-Command",
                        "Write-Host 'Connecting to Linux VPS (vps)...' -ForegroundColor Cyan; ssh vps",
                    ]
                )
        except Exception as e:
            messagebox.showerror("SSH Error", f"Failed to start SSH session: {e}")

    def _on_autostart_toggled(self):
        enabled = self.switch_autostart.get() == 1
        self.config_manager.set("start_with_windows", enabled)
        if self.on_toggle_autostart:
            self.on_toggle_autostart(enabled)

    def _on_save_settings_clicked(self):
        val_str = self.combo_interval.get()
        if "10" in val_str:
            sec = 10
        elif "15" in val_str:
            sec = 15
        elif "60" in val_str:
            sec = 60
        elif "2 min" in val_str:
            sec = 120
        elif "5 min" in val_str:
            sec = 300
        else:
            sec = 30
        self.config_manager.set("check_interval", sec)

        th_str = self.combo_threshold.get()
        if "1" in th_str:
            th = 1
        elif "3" in th_str:
            th = 3
        else:
            th = 2
        self.config_manager.set("failure_threshold", th)

        self.config_manager.set(
            "toast_notifications", self.switch_toast.get() == 1
        )
        self.config_manager.set("sound_alerts", self.switch_sound.get() == 1)
        self.config_manager.set(
            "minimize_to_tray", self.switch_minimize.get() == 1
        )

        messagebox.showinfo("Saved", "Settings updated successfully!")

    def _on_add_monitor_clicked(self):
        name = self.entry_name.get().strip()
        target = self.entry_target.get().strip()
        m_type = self.combo_type.get().lower()

        if not name or not target:
            messagebox.showwarning(
                "Input Error", "Please provide both Name and Target URL/Host."
            )
            return

        mon_id = f"custom-{int(datetime.now().timestamp())}"
        new_mon = {
            "id": mon_id,
            "name": name,
            "type": m_type,
            "target": target,
            "enabled": True,
        }

        if m_type == "tcp":
            port_val = self.entry_port.get().strip()
            new_mon["port"] = int(port_val) if port_val.isdigit() else 80
        elif m_type == "http":
            new_mon["expected_status"] = 200

        monitors = self.config_manager.get_monitors()
        monitors.append(new_mon)
        self.config_manager.save_monitors(monitors)

        self.entry_name.delete(0, "end")
        self.entry_target.delete(0, "end")
        self.entry_port.delete(0, "end")

        self._refresh_manage_monitors_list()
        self.monitor_engine.trigger_check_now()
        messagebox.showinfo(
            "Success", f"Monitor '{name}' has been added and scheduled!"
        )

    def _refresh_manage_monitors_list(self):
        for widget in self.frame_monitors_list.winfo_children():
            widget.destroy()

        monitors = self.config_manager.get_monitors()
        for idx, mon in enumerate(monitors):
            row = ctk.CTkFrame(
                self.frame_monitors_list,
                fg_color="#1e293b",
                corner_radius=8,
            )
            row.pack(fill="x", pady=4)

            sw = ctk.CTkSwitch(
                row,
                text="",
                width=45,
                command=lambda m=mon: self._toggle_monitor_enabled(m),
            )
            if mon.get("enabled", True):
                sw.select()
            sw.pack(side="left", padx=10, pady=8)

            info_text = f"{mon.get('name')}  •  [{mon.get('type').upper()}] {mon.get('target')}"
            lbl = ctk.CTkLabel(
                row,
                text=info_text,
                font=ctk.CTkFont(weight="bold"),
                text_color="#f8fafc",
            )
            lbl.pack(side="left", padx=6)

            btn_del = ctk.CTkButton(
                row,
                text="🗑️",
                width=36,
                fg_color="#b91c1c",
                hover_color="#991b1b",
                command=lambda m=mon: self._delete_monitor(m),
            )
            btn_del.pack(side="right", padx=10)

    def _toggle_monitor_enabled(self, monitor: Dict[str, Any]):
        monitor["enabled"] = not monitor.get("enabled", True)
        self.config_manager.save_monitors(self.config_manager.get_monitors())
        self.monitor_engine.trigger_check_now()

    def _delete_monitor(self, monitor: Dict[str, Any]):
        if messagebox.askyesno(
            "Delete Monitor",
            f"Are you sure you want to remove '{monitor.get('name')}'?",
        ):
            monitors = [
                m
                for m in self.config_manager.get_monitors()
                if m.get("id") != monitor.get("id")
            ]
            self.config_manager.save_monitors(monitors)
            self._refresh_manage_monitors_list()
            self.monitor_engine.trigger_check_now()

    def _copy_incident_logs(self):
        text = self.txt_incidents.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(text)
        messagebox.showinfo("Copied", "Incident logs copied to clipboard!")

    def _clear_incident_logs(self):
        if messagebox.askyesno(
            "Clear Logs", "Are you sure you want to clear the incident logs?"
        ):
            self.txt_incidents.delete("1.0", "end")
            self.notifier.incidents.clear()
            inc_file = os.path.join(
                os.path.dirname(os.path.abspath(__file__)), "incidents.log"
            )
            try:
                open(inc_file, "w").close()
            except Exception:
                pass

    def _append_incident_to_textbox(self, incident: Incident):
        color = "#94a3b8"
        if incident.level == "ALERT":
            color = "#f87171"
        elif incident.level == "RECOVERY":
            color = "#4ade80"
        elif incident.level == "INFO":
            color = "#38bdf8"

        line = f"[{incident.formatted_time()}] [{incident.level}] {incident.title}: {incident.message}\n"
        self.txt_incidents.insert("end", line)
        self.txt_incidents.see("end")

    # ---------------- Thread-safe Engine Callbacks ----------------

    def _on_engine_update_threadsafe(self, payload: Dict[str, Any]):
        self._enqueue_ui_callback(lambda p=payload: self._apply_engine_update(p))

    def _on_incident_logged_threadsafe(self, incident: Incident):
        self._enqueue_ui_callback(lambda inc=incident: self._append_incident_to_textbox(inc))

    def _apply_engine_update(self, payload: Dict[str, Any]):
        status = payload.get("overall_status", "unknown")
        down_count = payload.get("down_count", 0)
        total_count = payload.get("total_monitors", 0)
        results = payload.get("results", [])
        self.current_results = results

        if status == "rebooting":
            self.badge_status.configure(
                text="🔄 REBOOT IN PROGRESS (Awaiting server recovery...)",
                fg_color="#d97706",
                text_color="#ffffff",
            )
        elif status == "healthy":
            self.badge_status.configure(
                text=f"● ALL SYSTEMS OPERATIONAL ({total_count}/{total_count})",
                fg_color="#059669",
                text_color="#ffffff",
            )
        elif status == "degraded":
            self.badge_status.configure(
                text=f"▲ DEGRADED: {down_count} OF {total_count} SERVICES DOWN",
                fg_color="#d97706",
                text_color="#ffffff",
            )
        else:  # down
            self.badge_status.configure(
                text=f"■ CRITICAL ALERT: SERVER OUTAGE ({down_count} DOWN)",
                fg_color="#dc2626",
                text_color="#ffffff",
            )

        self.lbl_stat_monitors.configure(
            text=f"Monitors: {total_count - down_count}/{total_count} Operational"
        )
        if total_count > 0:
            uptime_pct = ((total_count - down_count) / total_count) * 100
            self.lbl_stat_uptime.configure(
                text=f"System Health: {uptime_pct:.1f}%",
                text_color="#10b981"
                if uptime_pct == 100
                else "#f59e0b"
                if uptime_pct > 50
                else "#ef4444",
            )

        latencies = [r.latency_ms for r in results if r.is_up]
        if latencies:
            avg_lat = sum(latencies) // len(latencies)
            self.lbl_stat_avg_latency.configure(
                text=f"Avg Latency: {avg_lat} ms"
            )

        last_t = payload.get("last_check_time")
        if last_t:
            self.lbl_last_checked.configure(
                text=f"Last checked: {last_t.strftime('%H:%M:%S')}"
            )

        self._render_monitor_cards(results)
        self._fetch_telemetry_async()

    def _render_monitor_cards(self, results: List[MonitorResult]):
        current_ids = {r.monitor_id for r in results}
        for mid in list(self.service_cards.keys()):
            if mid not in current_ids:
                self.service_cards[mid]["frame"].destroy()
                del self.service_cards[mid]

        for res in results:
            mid = res.monitor_id
            if mid not in self.service_cards:
                self._create_card_widget(res)
            self._update_card_widget(res)

    def _create_card_widget(self, res: MonitorResult):
        card = ctk.CTkFrame(
            self.scroll_cards, fg_color="#1e293b", corner_radius=10
        )
        card.pack(fill="x", padx=6, pady=4)

        lbl_dot = ctk.CTkLabel(
            card,
            text="●",
            font=ctk.CTkFont(size=20),
            width=30,
            text_color="#10b981",
        )
        lbl_dot.pack(side="left", padx=(12, 4))

        info_frame = ctk.CTkFrame(card, fg_color="transparent")
        info_frame.pack(side="left", fill="both", expand=True, padx=6, pady=10)

        lbl_name = ctk.CTkLabel(
            info_frame,
            text=res.name,
            font=ctk.CTkFont(size=14, weight="bold"),
            anchor="w",
            text_color="#f8fafc",
        )
        lbl_name.pack(anchor="w")

        lbl_target = ctk.CTkLabel(
            info_frame,
            text=f"[{res.monitor_type.upper()}]  {res.target}",
            font=ctk.CTkFont(size=11),
            anchor="w",
            text_color="#94a3b8",
        )
        lbl_target.pack(anchor="w")

        right_frame = ctk.CTkFrame(card, fg_color="transparent")
        right_frame.pack(side="right", padx=12, pady=10)

        lbl_latency = ctk.CTkLabel(
            right_frame,
            text="-- ms",
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#334155",
            corner_radius=6,
            padx=8,
            pady=3,
        )
        lbl_latency.pack(side="left", padx=8)

        lbl_msg = ctk.CTkLabel(
            right_frame,
            text="",
            font=ctk.CTkFont(size=12),
            text_color="#cbd5e1",
            width=150,
            anchor="w",
        )
        lbl_msg.pack(side="left", padx=6)

        btn_action = ctk.CTkButton(
            right_frame,
            text="Open",
            width=55,
            height=28,
            fg_color="#0284c7",
            hover_color="#0369a1",
            command=lambda target=res.target, m_type=res.monitor_type: self._on_card_action_clicked(
                target, m_type
            ),
        )
        btn_action.pack(side="left", padx=4)

        self.service_cards[res.monitor_id] = {
            "frame": card,
            "dot": lbl_dot,
            "name": lbl_name,
            "target": lbl_target,
            "latency": lbl_latency,
            "message": lbl_msg,
            "action": btn_action,
        }

    def _update_card_widget(self, res: MonitorResult):
        card = self.service_cards.get(res.monitor_id)
        if not card:
            return

        if res.is_up:
            card["dot"].configure(text="●", text_color="#10b981")
            lat = res.latency_ms
            if lat < 120:
                lat_color = "#065f46"
            elif lat < 450:
                lat_color = "#1e3a8a"
            else:
                lat_color = "#854d0e"
            card["latency"].configure(text=f"{lat} ms", fg_color=lat_color)
            card["message"].configure(
                text=res.message, text_color="#cbd5e1"
            )
        else:
            card["dot"].configure(text="✖", text_color="#ef4444")
            card["latency"].configure(text="DOWN", fg_color="#7f1d1d")
            card["message"].configure(
                text=res.message[:28], text_color="#f87171"
            )

        if res.monitor_type == "http":
            card["action"].configure(text="🌐 Open")
        elif res.monitor_type == "tcp":
            card["action"].configure(text="💻 SSH" if "22" in res.target else "⚡ Probe")
        else:
            card["action"].configure(text="🔍 Ping")

    def _on_card_action_clicked(self, target: str, m_type: str):
        if m_type == "http":
            webbrowser.open(target)
        elif m_type == "tcp" and "22" in target:
            self._launch_ssh()
        else:
            self.monitor_engine.trigger_check_now()

    def _update_countdown_label(self):
        if not self._widget_alive():
            return
        self._cancel_timer_handle("_countdown_after_id")
        sec = self.monitor_engine.next_check_countdown
        if self.monitor_engine.is_rebooting:
            self.lbl_countdown.configure(
                text="• 🔄 REBOOTING... Fast polling (3s)",
                text_color="#f59e0b",
            )
        elif sec > 0:
            self.lbl_countdown.configure(
                text=f"• ⏱️ Next check: {sec}s",
                text_color="#94a3b8",
            )
        else:
            self.lbl_countdown.configure(
                text="• ⚡ Probing endpoints...",
                text_color="#38bdf8",
            )
        if self._widget_alive():
            self._countdown_after_id = self.after(1000, self._update_countdown_label)

    def _schedule_telemetry_polling(self):
        if not self._widget_alive():
            return
        self._cancel_timer_handle("_polling_after_id")
        tick = getattr(self, "_polling_tick_count", 0)
        self._polling_tick_count = tick + 1
        try:
            self._fetch_telemetry_async()
            if tick % 2 == 0:
                self._fetch_threat_intel_async()
        except Exception:
            pass
        if self._widget_alive():
            # Auto-refresh live hardware telemetry every 15s and threat intel every 30s
            self._polling_after_id = self.after(15000, self._schedule_telemetry_polling)

    def _on_close_requested(self):
        if self.config_manager.get("minimize_to_tray", True):
            self.withdraw()
            self.notifier.show_toast(
                "Running in Background",
                "Server Status Monitor is active in your system tray.",
            )
        else:
            self._cancel_scheduled_timers()
            if self.on_exit_callback:
                self.on_exit_callback()
            else:
                self.destroy()

    def show_window(self):
        self.deiconify()
        self.lift()
        self.focus_force()

    def show_incidents_tab(self):
        self.show_window()
        self.tabview.set("📋 Incident Log")

    def show_threats_tab(self):
        self.show_window()
        self.tabview.set("🛡️ Threat Intel (Elastic)")

    def show_actions_tab(self):
        self.show_window()
        self.tabview.set("⚡ Server Actions & Reboot")
