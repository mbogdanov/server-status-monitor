"""
DEPRECATED: Legacy CustomTkinter Resource Breakdown & Consumption Inspector Dialog.

This module is deprecated and superseded by the interactive Resource Consumption
Inspector modal in `web_index.html` (served via `desktop_app.py`).
"""

import queue
import threading
import tkinter as tk
from typing import Any, Callable, Dict, List, Optional
import warnings
import customtkinter as ctk
from remote_ops import RemoteOps

warnings.warn(
    "resource_inspector_dialog.py is deprecated and superseded by web_index.html via desktop_app.py.",
    DeprecationWarning,
    stacklevel=2,
)


def _get_rss_badge_color(rss_val: Any) -> str:
    """Safely determine RAM RSS badge color without crashing on malformed strings."""
    if not isinstance(rss_val, str):
        return "#334155"
    text = rss_val.strip()
    if not text:
        return "#334155"
    if "GB" in text:
        return "#9333ea"
    if "MB" in text:
        parts = text.split()
        if parts:
            try:
                if int(float(parts[0])) > 250:
                    return "#0284c7"
            except (ValueError, TypeError, OverflowError):
                return "#334155"
    return "#334155"


class ResourceBreakdownDialog(ctk.CTkToplevel):
    """
    Dedicated diagnostic modal window displaying what is consuming CPU, RAM, or Disk Storage.
    Supports seamless switching between CPU, RAM, and Disk breakdowns with live VPS metrics.
    """

    def __init__(
        self,
        parent,
        res_type: str = "cpu",
        remote_ops: Optional[RemoteOps] = None,
    ):
        super().__init__(parent)
        self.parent = parent
        self.remote_ops = remote_ops or RemoteOps()
        self.current_type = res_type.lower().strip()
        if self.current_type not in ("cpu", "ram", "disk"):
            self.current_type = "cpu"

        self.geometry("900x820")
        self.minsize(780, 680)
        self.configure(fg_color="#0b1120")

        self.transient(parent)
        self.grab_set()

        # Center on parent
        try:
            self.update_idletasks()
            pw = parent.winfo_width()
            ph = parent.winfo_height()
            px = parent.winfo_rootx() + (pw - 900) // 2
            py = parent.winfo_rooty() + (ph - 820) // 2
            self.geometry(f"+{max(20, px)}+{max(20, py)}")
        except Exception:
            pass

        self._request_generation: int = 0
        self._ui_queue: queue.Queue = queue.Queue()
        self._ui_queue_after_id: Optional[str] = None
        self._is_closing: bool = False

        self._build_top_bar()
        self._build_header_card()

        self.scroll_body = ctk.CTkScrollableFrame(self, fg_color="transparent")
        self.scroll_body.pack(fill="both", expand=True, padx=16, pady=8)

        self._build_footer()
        self._drain_ui_queue()

        # Load initial data
        self.switch_resource(self.current_type)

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

    def _build_top_bar(self):
        self.top_bar = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        self.top_bar.pack(fill="x", padx=16, pady=(16, 6))

        # Title & Subtitle Left
        left_box = ctk.CTkFrame(self.top_bar, fg_color="transparent")
        left_box.pack(side="left", padx=14, pady=10)

        self.lbl_dialog_title = ctk.CTkLabel(
            left_box,
            text="⚡ Hardware Resource Consumption Inspector",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color="#f8fafc",
        )
        self.lbl_dialog_title.pack(anchor="w")

        self.lbl_dialog_sub = ctk.CTkLabel(
            left_box,
            text="Live process breakdown, container resource shares & filesystem usage on Linux VPS",
            font=ctk.CTkFont(size=11),
            text_color="#94a3b8",
        )
        self.lbl_dialog_sub.pack(anchor="w", pady=(1, 0))

        # Right Controls: Tabs & Refresh
        right_box = ctk.CTkFrame(self.top_bar, fg_color="transparent")
        right_box.pack(side="right", padx=14, pady=10)

        self.btn_tab_cpu = ctk.CTkButton(
            right_box,
            text="⚡ CPU & Cores",
            width=105,
            height=30,
            command=lambda: self.switch_resource("cpu"),
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_tab_cpu.pack(side="left", padx=3)

        self.btn_tab_ram = ctk.CTkButton(
            right_box,
            text="🧠 System RAM",
            width=105,
            height=30,
            command=lambda: self.switch_resource("ram"),
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_tab_ram.pack(side="left", padx=3)

        self.btn_tab_disk = ctk.CTkButton(
            right_box,
            text="💾 Root Disk",
            width=100,
            height=30,
            command=lambda: self.switch_resource("disk"),
            font=ctk.CTkFont(size=11, weight="bold"),
        )
        self.btn_tab_disk.pack(side="left", padx=3)

        self.btn_refresh = ctk.CTkButton(
            right_box,
            text="🔄",
            width=36,
            height=30,
            command=self.refresh_current,
            fg_color="#334155",
            hover_color="#475569",
            font=ctk.CTkFont(size=13, weight="bold"),
        )
        self.btn_refresh.pack(side="left", padx=(6, 0))

    def _build_header_card(self):
        self.header_card = ctk.CTkFrame(self, fg_color="#0f172a", corner_radius=10)
        self.header_card.pack(fill="x", padx=16, pady=4)

        self.hdr_content = ctk.CTkFrame(self.header_card, fg_color="transparent")
        self.hdr_content.pack(fill="x", padx=16, pady=12)

        self.lbl_hdr_metric = ctk.CTkLabel(
            self.hdr_content,
            text="Loading metric...",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#38bdf8",
        )
        self.lbl_hdr_metric.pack(anchor="w")

        self.prog_hdr = ctk.CTkProgressBar(self.hdr_content, height=8, corner_radius=4)
        self.prog_hdr.set(0)
        self.prog_hdr.pack(fill="x", pady=(6, 6))

        self.lbl_hdr_details = ctk.CTkLabel(
            self.hdr_content,
            text="Querying live VPS subsystem via SSH...",
            font=ctk.CTkFont(size=12),
            text_color="#94a3b8",
        )
        self.lbl_hdr_details.pack(anchor="w")

    def _build_footer(self):
        footer = ctk.CTkFrame(self, fg_color="#1e293b", corner_radius=10)
        footer.pack(fill="x", padx=16, pady=(6, 14))

        self.lbl_footer_status = ctk.CTkLabel(
            footer,
            text="🟢 Live Connection: Linux VPS (192.0.2.10)",
            font=ctk.CTkFont(size=11),
            text_color="#10b981",
        )
        self.lbl_footer_status.pack(side="left", padx=16, pady=8)

        btn_close = ctk.CTkButton(
            footer,
            text="Close",
            width=85,
            command=self.destroy,
            fg_color="#334155",
            hover_color="#475569",
        )
        btn_close.pack(side="right", padx=14, pady=8)

    def switch_resource(self, res_type: str):
        self.current_type = res_type

        # Update button highlights
        self.btn_tab_cpu.configure(
            fg_color="#0284c7" if res_type == "cpu" else "#1e293b",
            hover_color="#0369a1" if res_type == "cpu" else "#334155",
        )
        self.btn_tab_ram.configure(
            fg_color="#9333ea" if res_type == "ram" else "#1e293b",
            hover_color="#7e22ce" if res_type == "ram" else "#334155",
        )
        self.btn_tab_disk.configure(
            fg_color="#059669" if res_type == "disk" else "#1e293b",
            hover_color="#047857" if res_type == "disk" else "#334155",
        )

        titles = {
            "cpu": ("⚡ CPU Load & Cores Consumption", "#38bdf8"),
            "ram": ("🧠 System RAM Memory Consumption", "#c084fc"),
            "disk": ("💾 Root Disk Storage Consumption", "#34d399"),
        }
        title_text, color = titles.get(res_type, ("Resource Breakdown", "#38bdf8"))
        self.title(f"{title_text} — Linux VPS")
        self.lbl_dialog_title.configure(text=title_text)

        self.refresh_current()

    def refresh_current(self):
        if not self._widget_alive():
            return

        self._request_generation += 1
        request_gen = self._request_generation
        res_type = self.current_type

        # Clear scroll body and show loading state
        for widget in self.scroll_body.winfo_children():
            widget.destroy()

        self.lbl_hdr_metric.configure(text="⏳ Querying Linux VPS...", text_color="#94a3b8")
        self.lbl_hdr_details.configure(text="Executing live forensic breakdown commands via SSH...")
        self.prog_hdr.configure(progress_color="#38bdf8")
        self.prog_hdr.set(0.1)

        loading_lbl = ctk.CTkLabel(
            self.scroll_body,
            text="📡 Gathering process table, container telemetry & storage mapping...",
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#38bdf8",
        )
        loading_lbl.pack(pady=40)

        def _fetch_worker():
            data = self.remote_ops.get_resource_breakdown(res_type)
            self._enqueue_ui_callback(
                lambda rt=res_type, d=data, gen=request_gen: self._render_data(rt, d, gen)
            )

        threading.Thread(target=_fetch_worker, daemon=True).start()

    def _render_data(
        self,
        res_type: str,
        data: Optional[Dict[str, Any]],
        request_gen: Optional[int] = None,
    ):
        if not self._widget_alive():
            return
        if request_gen is not None and request_gen != self._request_generation:
            return
        if res_type != self.current_type:
            return

        for widget in self.scroll_body.winfo_children():
            widget.destroy()

        if not data:
            err_box = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            err_box.pack(fill="x", padx=10, pady=20)
            ctk.CTkLabel(
                err_box,
                text="❌ Failed to retrieve breakdown data from VPS.",
                font=ctk.CTkFont(size=14, weight="bold"),
                text_color="#ef4444",
            ).pack(padx=20, pady=16)
            self.lbl_hdr_metric.configure(text="Unavailable", text_color="#ef4444")
            return

        if res_type == "cpu":
            self._render_cpu(data)
        elif res_type == "ram":
            self._render_ram(data)
        elif res_type == "disk":
            self._render_disk(data)

    # ---------------- ⚡ CPU RENDERER ----------------
    def _render_cpu(self, data: Dict[str, Any]):
        load_1m = data.get("load_1m", "--")
        load_5m = data.get("load_5m", "--")
        load_15m = data.get("load_15m", "--")
        cores = data.get("cores", 8)
        load_pct = data.get("load_pct", "0%")
        model = data.get("model", "AMD EPYC Processor")

        try:
            pct_num = float(load_pct.replace("%", "")) / 100.0
        except Exception:
            pct_num = 0.0

        color = "#ef4444" if pct_num > 0.85 else "#f59e0b" if pct_num > 0.65 else "#38bdf8"
        status_text = "OVERLOADED" if pct_num > 0.85 else "ELEVATED" if pct_num > 0.65 else "NORMAL"

        self.lbl_hdr_metric.configure(
            text=f"CPU Load: {load_1m} ({load_pct} Capacity)  •  Status: {status_text}",
            text_color=color,
        )
        self.prog_hdr.set(min(1.0, max(0.0, pct_num)))
        self.prog_hdr.configure(progress_color=color)
        self.lbl_hdr_details.configure(
            text=f"Cores: {cores} Dedicated vCPUs  |  Averages: 1m={load_1m}, 5m={load_5m}, 15m={load_15m}  |  Model: {model}"
        )

        # 1. Docker Containers CPU
        containers = data.get("containers", [])
        if containers:
            self._build_section_header("🐳 Active Docker Containers (Live CPU Usage)")
            cont_box = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            cont_box.pack(fill="x", padx=4, pady=(0, 12))

            for c in containers:
                row = ctk.CTkFrame(cont_box, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=4)

                c_name = c.get("name", "container")
                c_cpu = c.get("cpu", "0%")
                c_mem = c.get("mem", "--")
                c_pids = c.get("pids", "--")

                ctk.CTkLabel(
                    row,
                    text=f"● {c_name}",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#f8fafc",
                    width=200,
                    anchor="w",
                ).pack(side="left")

                badge = ctk.CTkLabel(
                    row,
                    text=f"CPU: {c_cpu}",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    fg_color="#0284c7" if "0.00%" not in c_cpu else "#334155",
                    text_color="#ffffff",
                    corner_radius=6,
                    padx=8,
                    pady=2,
                )
                badge.pack(side="left", padx=8)

                ctk.CTkLabel(
                    row,
                    text=f"RAM: {c_mem}  |  PIDs: {c_pids}",
                    font=ctk.CTkFont(size=11),
                    text_color="#94a3b8",
                ).pack(side="left", padx=8)

        # 2. Top Processes Table
        procs = data.get("processes", [])
        self._build_section_header(f"⚡ Top {len(procs)} System Processes Consuming CPU (Sorted by %CPU)")

        proc_frame = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
        proc_frame.pack(fill="x", padx=4, pady=(0, 10))

        # Table Header
        th = ctk.CTkFrame(proc_frame, fg_color="#0f172a", corner_radius=6)
        th.pack(fill="x", padx=8, pady=(8, 4))
        ctk.CTkLabel(th, text="PID", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=60, anchor="w").pack(side="left", padx=6)
        ctk.CTkLabel(th, text="USER", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=70, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="%CPU", font=ctk.CTkFont(size=10, weight="bold"), text_color="#38bdf8", width=65, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="%MEM", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=65, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="TIME", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=80, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="PROCESS & COMMAND", font=ctk.CTkFont(size=10, weight="bold"), text_color="#94a3b8", anchor="w").pack(side="left", fill="x", expand=True)

        for p in procs:
            p_row = ctk.CTkFrame(proc_frame, fg_color="transparent")
            p_row.pack(fill="x", padx=8, pady=3)

            cpu_val = p.get("cpu", "0%")
            try:
                c_num = float(cpu_val.replace("%", ""))
                badge_bg = "#dc2626" if c_num > 50 else "#f59e0b" if c_num > 15 else "#0284c7" if c_num > 2 else "#334155"
            except Exception:
                badge_bg = "#334155"

            ctk.CTkLabel(p_row, text=p.get("pid", "--"), font=ctk.CTkFont(family="Consolas", size=11), text_color="#94a3b8", width=60, anchor="w").pack(side="left", padx=6)
            ctk.CTkLabel(p_row, text=p.get("user", "--"), font=ctk.CTkFont(size=11), text_color="#cbd5e1", width=70, anchor="w").pack(side="left")

            cpu_badge = ctk.CTkLabel(
                p_row,
                text=cpu_val,
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                fg_color=badge_bg,
                text_color="#ffffff",
                corner_radius=4,
                width=55,
                pady=1,
            )
            cpu_badge.pack(side="left", padx=(0, 10))

            ctk.CTkLabel(p_row, text=p.get("mem", "--"), font=ctk.CTkFont(family="Consolas", size=11), text_color="#94a3b8", width=65, anchor="w").pack(side="left")
            ctk.CTkLabel(p_row, text=p.get("time", "--"), font=ctk.CTkFont(family="Consolas", size=10), text_color="#64748b", width=80, anchor="w").pack(side="left")

            cmd_text = f"{p.get('name', '')} — {p.get('cmd', '')}"
            ctk.CTkLabel(
                p_row,
                text=cmd_text,
                font=ctk.CTkFont(family="Consolas", size=10),
                text_color="#e2e8f0",
                anchor="w",
            ).pack(side="left", fill="x", expand=True)

    # ---------------- 🧠 RAM RENDERER ----------------
    def _render_ram(self, data: Dict[str, Any]):
        summary = data.get("summary", {})
        used = summary.get("used", "--")
        total = summary.get("total", "--")
        free = summary.get("free", "--")
        avail = summary.get("available", "--")
        cache = summary.get("cache", "--")
        pct = summary.get("pct", "0%")

        try:
            pct_num = float(pct.replace("%", "")) / 100.0
        except Exception:
            pct_num = 0.0

        color = "#ef4444" if pct_num > 0.90 else "#f59e0b" if pct_num > 0.75 else "#c084fc"

        self.lbl_hdr_metric.configure(
            text=f"RAM Usage: {used} / {total} ({pct} Used)  •  Available: {avail}",
            text_color=color,
        )
        self.prog_hdr.set(min(1.0, max(0.0, pct_num)))
        self.prog_hdr.configure(progress_color=color)
        self.lbl_hdr_details.configure(
            text=f"Available: {avail}  |  Free: {free}  |  Buffers/Cache: {cache}  |  Total Installed: {total}"
        )

        # 1. Docker Containers Memory
        containers = data.get("containers", [])
        if containers:
            self._build_section_header("🐳 Active Docker Containers (Live Memory Usage)")
            cont_box = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            cont_box.pack(fill="x", padx=4, pady=(0, 12))

            for c in containers:
                row = ctk.CTkFrame(cont_box, fg_color="transparent")
                row.pack(fill="x", padx=12, pady=4)

                c_name = c.get("name", "container")
                c_mem = c.get("mem", "--")
                c_cpu = c.get("cpu", "0%")
                c_pids = c.get("pids", "--")

                ctk.CTkLabel(
                    row,
                    text=f"● {c_name}",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#f8fafc",
                    width=200,
                    anchor="w",
                ).pack(side="left")

                badge = ctk.CTkLabel(
                    row,
                    text=f"RAM: {c_mem}",
                    font=ctk.CTkFont(size=11, weight="bold"),
                    fg_color="#9333ea" if "GiB" in c_mem else "#334155",
                    text_color="#ffffff",
                    corner_radius=6,
                    padx=8,
                    pady=2,
                )
                badge.pack(side="left", padx=8)

                ctk.CTkLabel(
                    row,
                    text=f"CPU: {c_cpu}  |  PIDs: {c_pids}",
                    font=ctk.CTkFont(size=11),
                    text_color="#94a3b8",
                ).pack(side="left", padx=8)

        # 2. Top Processes by RAM (RSS)
        procs = data.get("processes", [])
        self._build_section_header(f"🧠 Top {len(procs)} Memory Consuming Processes (Sorted by Resident Set Size)")

        proc_frame = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
        proc_frame.pack(fill="x", padx=4, pady=(0, 10))

        # Table Header
        th = ctk.CTkFrame(proc_frame, fg_color="#0f172a", corner_radius=6)
        th.pack(fill="x", padx=8, pady=(8, 4))
        ctk.CTkLabel(th, text="PID", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=60, anchor="w").pack(side="left", padx=6)
        ctk.CTkLabel(th, text="USER", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=70, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="RSS MEM", font=ctk.CTkFont(size=10, weight="bold"), text_color="#c084fc", width=80, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="%MEM", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=55, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="%CPU", font=ctk.CTkFont(size=10, weight="bold"), text_color="#64748b", width=55, anchor="w").pack(side="left")
        ctk.CTkLabel(th, text="PROCESS & COMMAND", font=ctk.CTkFont(size=10, weight="bold"), text_color="#94a3b8", anchor="w").pack(side="left", fill="x", expand=True)

        for p in procs:
            p_row = ctk.CTkFrame(proc_frame, fg_color="transparent")
            p_row.pack(fill="x", padx=8, pady=3)

            rss_val = p.get("rss", "--")
            rss_text = "--" if rss_val is None else str(rss_val)
            badge_bg = _get_rss_badge_color(rss_val)

            ctk.CTkLabel(p_row, text=p.get("pid", "--"), font=ctk.CTkFont(family="Consolas", size=11), text_color="#94a3b8", width=60, anchor="w").pack(side="left", padx=6)
            ctk.CTkLabel(p_row, text=p.get("user", "--"), font=ctk.CTkFont(size=11), text_color="#cbd5e1", width=70, anchor="w").pack(side="left")

            rss_badge = ctk.CTkLabel(
                p_row,
                text=rss_text,
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                fg_color=badge_bg,
                text_color="#ffffff",
                corner_radius=4,
                width=75,
                pady=1,
            )
            rss_badge.pack(side="left", padx=(0, 6))

            ctk.CTkLabel(p_row, text=p.get("mem", "--"), font=ctk.CTkFont(family="Consolas", size=11), text_color="#94a3b8", width=55, anchor="w").pack(side="left")
            ctk.CTkLabel(p_row, text=p.get("cpu", "--"), font=ctk.CTkFont(family="Consolas", size=11), text_color="#64748b", width=55, anchor="w").pack(side="left")

            cmd_text = f"{p.get('name', '')} — {p.get('cmd', '')}"
            ctk.CTkLabel(
                p_row,
                text=cmd_text,
                font=ctk.CTkFont(family="Consolas", size=10),
                text_color="#e2e8f0",
                anchor="w",
            ).pack(side="left", fill="x", expand=True)

    # ---------------- 💾 DISK RENDERER ----------------
    def _render_disk(self, data: Dict[str, Any]):
        summary = data.get("summary", {})
        used = summary.get("used", "--")
        size = summary.get("size", "--")
        avail = summary.get("avail", "--")
        pct = summary.get("pct", "0%")
        fs = summary.get("filesystem", "/dev/sda1")
        fstype = summary.get("type", "ext4")

        try:
            pct_num = float(pct.replace("%", "")) / 100.0
        except Exception:
            pct_num = 0.0

        color = "#ef4444" if pct_num > 0.90 else "#f59e0b" if pct_num > 0.75 else "#34d399"

        self.lbl_hdr_metric.configure(
            text=f"Disk Storage: {used} Used of {size} ({pct} Capacity)  •  {avail} Free",
            text_color=color,
        )
        self.prog_hdr.set(min(1.0, max(0.0, pct_num)))
        self.prog_hdr.configure(progress_color=color)
        self.lbl_hdr_details.configure(
            text=f"Filesystem: {fs} ({fstype}) mounted on /  |  Used: {used}  |  Free Available: {avail}  |  Total: {size}"
        )

        # 1. Major Storage Directories Breakdown
        directories = data.get("directories", [])
        if directories:
            self._build_section_header("📁 Major Storage Categories & Subsystems (What is Consuming Disk)")
            dir_box = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            dir_box.pack(fill="x", padx=4, pady=(0, 12))

            for d in directories:
                d_card = ctk.CTkFrame(dir_box, fg_color="#0f172a", corner_radius=6)
                d_card.pack(fill="x", padx=10, pady=5)

                top_line = ctk.CTkFrame(d_card, fg_color="transparent")
                top_line.pack(fill="x", padx=12, pady=(8, 2))

                ctk.CTkLabel(
                    top_line,
                    text=d.get("name", "Directory"),
                    font=ctk.CTkFont(size=13, weight="bold"),
                    text_color="#f8fafc",
                ).pack(side="left")

                size_badge = ctk.CTkLabel(
                    top_line,
                    text=d.get("size", "--"),
                    font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
                    fg_color="#059669",
                    text_color="#ffffff",
                    corner_radius=6,
                    padx=10,
                    pady=2,
                )
                size_badge.pack(side="right")

                bot_line = ctk.CTkFrame(d_card, fg_color="transparent")
                bot_line.pack(fill="x", padx=12, pady=(0, 8))

                path_str = f"Path: {d.get('path', '')}  •  {d.get('desc', '')}"
                ctk.CTkLabel(
                    bot_line,
                    text=path_str,
                    font=ctk.CTkFont(size=11),
                    text_color="#94a3b8",
                ).pack(side="left")

        # 2. Docker Engine Storage Breakdown
        docker_summary = data.get("docker_summary", [])
        if docker_summary:
            self._build_section_header("🐳 Docker Storage Breakdown (Images, Containers, Volumes)")
            doc_frame = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            doc_frame.pack(fill="x", padx=4, pady=(0, 12))

            row_grid = ctk.CTkFrame(doc_frame, fg_color="transparent")
            row_grid.pack(fill="x", padx=10, pady=8)

            for d_item in docker_summary:
                b_card = ctk.CTkFrame(row_grid, fg_color="#0f172a", corner_radius=6)
                b_card.pack(side="left", fill="both", expand=True, padx=4, pady=2)

                ctk.CTkLabel(
                    b_card,
                    text=d_item.get("type", "Type"),
                    font=ctk.CTkFont(size=11, weight="bold"),
                    text_color="#94a3b8",
                ).pack(anchor="w", padx=10, pady=(6, 2))

                ctk.CTkLabel(
                    b_card,
                    text=d_item.get("size", "--"),
                    font=ctk.CTkFont(size=14, weight="bold"),
                    text_color="#38bdf8",
                ).pack(anchor="w", padx=10, pady=(0, 2))

                ctk.CTkLabel(
                    b_card,
                    text=f"Total: {d_item.get('total', '--')} | Active: {d_item.get('active', '--')}",
                    font=ctk.CTkFont(size=10),
                    text_color="#64748b",
                ).pack(anchor="w", padx=10, pady=(0, 6))

        # 3. Top Docker Images
        docker_images = data.get("docker_images", [])
        if docker_images:
            self._build_section_header("📦 Top Docker Container Images by Disk Size")
            img_frame = ctk.CTkFrame(self.scroll_body, fg_color="#1e293b", corner_radius=8)
            img_frame.pack(fill="x", padx=4, pady=(0, 10))

            for img in docker_images:
                i_row = ctk.CTkFrame(img_frame, fg_color="transparent")
                i_row.pack(fill="x", padx=12, pady=3)

                ctk.CTkLabel(
                    i_row,
                    text=f"🏷️ {img.get('name', '--')}",
                    font=ctk.CTkFont(family="Consolas", size=11),
                    text_color="#cbd5e1",
                    anchor="w",
                ).pack(side="left", fill="x", expand=True)

                ctk.CTkLabel(
                    i_row,
                    text=img.get("size", "--"),
                    font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                    text_color="#34d399",
                ).pack(side="right")

    def _build_section_header(self, text: str):
        sec = ctk.CTkLabel(
            self.scroll_body,
            text=text,
            font=ctk.CTkFont(size=13, weight="bold"),
            text_color="#f8fafc",
        )
        sec.pack(anchor="w", padx=6, pady=(10, 4))
