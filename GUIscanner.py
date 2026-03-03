import json
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

import scanner  # your existing scanner.py


class ScannerGUI(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Beginner Network + Website Scanner")
        self.geometry("980x650")

        self._build_ui()

    def _build_ui(self):
        notebook = ttk.Notebook(self)
        notebook.pack(fill="both", expand=True)

        # Tabs
        self.net_tab = ttk.Frame(notebook)
        self.web_tab = ttk.Frame(notebook)
        self.about_tab = ttk.Frame(notebook)

        notebook.add(self.net_tab, text="Network Port Scanner")
        notebook.add(self.web_tab, text="Website Scanner")
        notebook.add(self.about_tab, text="About")

        self._build_network_tab()
        self._build_website_tab()
        self._build_about_tab()

    def _build_network_tab(self):
        frm = ttk.Frame(self.net_tab, padding=12)
        frm.pack(fill="both", expand=True)

        # Inputs
        inp = ttk.LabelFrame(frm, text="Scan Settings", padding=10)
        inp.pack(fill="x")

        ttk.Label(inp, text="Target (IP, Hostname, or CIDR):").grid(row=0, column=0, sticky="w", padx=6, pady=6)
        self.net_target = ttk.Entry(inp, width=45)
        self.net_target.grid(row=0, column=1, sticky="w", padx=6, pady=6)
        self.net_target.insert(0, "127.0.0.1")

        ttk.Label(inp, text="Ports (examples: 80 or 22,80,443 or 1-1024):").grid(row=1, column=0, sticky="w", padx=6, pady=6)
        self.net_ports = ttk.Entry(inp, width=45)
        self.net_ports.grid(row=1, column=1, sticky="w", padx=6, pady=6)
        self.net_ports.insert(0, "22,80,443")

        ttk.Label(inp, text="Timeout (seconds):").grid(row=0, column=2, sticky="w", padx=6, pady=6)
        self.net_timeout = ttk.Entry(inp, width=10)
        self.net_timeout.grid(row=0, column=3, sticky="w", padx=6, pady=6)
        self.net_timeout.insert(0, "1.0")

        ttk.Label(inp, text="Workers:").grid(row=1, column=2, sticky="w", padx=6, pady=6)
        self.net_workers = ttk.Entry(inp, width=10)
        self.net_workers.grid(row=1, column=3, sticky="w", padx=6, pady=6)
        self.net_workers.insert(0, "200")

        self.net_allow_public = tk.BooleanVar(value=False)
        ttk.Checkbutton(inp, text="Allow public targets (only with permission)", variable=self.net_allow_public).grid(
            row=2, column=0, columnspan=2, sticky="w", padx=6, pady=6
        )

        btns = ttk.Frame(inp)
        btns.grid(row=2, column=2, columnspan=2, sticky="e", padx=6, pady=6)

        self.net_scan_btn = ttk.Button(btns, text="Start Network Scan", command=self.start_network_scan)
        self.net_scan_btn.pack(side="left", padx=6)

        ttk.Button(btns, text="Save Results as JSON", command=self.save_network_json).pack(side="left", padx=6)

        # Results
        res_box = ttk.LabelFrame(frm, text="Results", padding=10)
        res_box.pack(fill="both", expand=True, pady=(12, 0))

        self.net_text = tk.Text(res_box, wrap="none")
        self.net_text.pack(fill="both", expand=True)

        self.net_report = None

    def _build_website_tab(self):
        frm = ttk.Frame(self.web_tab, padding=12)
        frm.pack(fill="both", expand=True)

        inp = ttk.LabelFrame(frm, text="Scan Settings", padding=10)
        inp.pack(fill="x")

        ttk.Label(inp, text="Website URL (example: http://127.0.0.1 or https://example.com):").grid(
            row=0, column=0, sticky="w", padx=6, pady=6
        )
        self.web_url = ttk.Entry(inp, width=55)
        self.web_url.grid(row=0, column=1, sticky="w", padx=6, pady=6)
        self.web_url.insert(0, "http://127.0.0.1")

        ttk.Label(inp, text="Timeout (seconds):").grid(row=0, column=2, sticky="w", padx=6, pady=6)
        self.web_timeout = ttk.Entry(inp, width=10)
        self.web_timeout.grid(row=0, column=3, sticky="w", padx=6, pady=6)
        self.web_timeout.insert(0, "2.0")

        self.web_no_tls_verify = tk.BooleanVar(value=False)
        ttk.Checkbutton(inp, text="Disable TLS verification (lab only)", variable=self.web_no_tls_verify).grid(
            row=1, column=0, columnspan=2, sticky="w", padx=6, pady=6
        )

        self.web_allow_public = tk.BooleanVar(value=False)
        ttk.Checkbutton(inp, text="Allow public targets (only with permission)", variable=self.web_allow_public).grid(
            row=1, column=2, columnspan=2, sticky="w", padx=6, pady=6
        )

        btns = ttk.Frame(inp)
        btns.grid(row=2, column=0, columnspan=4, sticky="e", padx=6, pady=6)

        self.web_scan_btn = ttk.Button(btns, text="Start Website Scan", command=self.start_website_scan)
        self.web_scan_btn.pack(side="left", padx=6)

        ttk.Button(btns, text="Save Results as JSON", command=self.save_website_json).pack(side="left", padx=6)
        ttk.Button(btns, text="Save Results as HTML", command=self.save_website_html).pack(side="left", padx=6)

        res_box = ttk.LabelFrame(frm, text="Results", padding=10)
        res_box.pack(fill="both", expand=True, pady=(12, 0))

        self.web_text = tk.Text(res_box, wrap="none")
        self.web_text.pack(fill="both", expand=True)

        self.web_report = None

    def _build_about_tab(self):
        frm = ttk.Frame(self.about_tab, padding=14)
        frm.pack(fill="both", expand=True)

        msg = (
            "This beginner-friendly tool provides:\n\n"
            "1) Network port scanning (TCP connect scan)\n"
            "2) Website security checks (headers audit, TLS certificate info, risky methods, common paths)\n\n"
            "Safety:\n"
            "- Public targets are blocked by default.\n"
            "- Only scan systems you own or have explicit permission to test.\n"
        )
        ttk.Label(frm, text=msg, justify="left").pack(anchor="w")

    # -------- Helpers --------

    def _pretty(self, data) -> str:
        return json.dumps(data, indent=2, ensure_ascii=False)

    def _set_net_busy(self, busy: bool):
        self.net_scan_btn.config(state=("disabled" if busy else "normal"))

    def _set_web_busy(self, busy: bool):
        self.web_scan_btn.config(state=("disabled" if busy else "normal"))

    # -------- Network Scan --------

    def start_network_scan(self):
        target = self.net_target.get().strip()
        ports_str = self.net_ports.get().strip()
        allow_public = self.net_allow_public.get()

        if not target:
            messagebox.showerror("Error", "Please enter a target.")
            return

        try:
            ports = scanner.parse_ports(ports_str)
            if not ports:
                raise ValueError("No valid ports.")
        except Exception:
            messagebox.showerror("Error", "Ports format invalid. Examples: 80 or 22,80,443 or 1-1024")
            return

        try:
            timeout = float(self.net_timeout.get().strip())
            workers = int(self.net_workers.get().strip())
        except Exception:
            messagebox.showerror("Error", "Timeout must be a number and workers must be an integer.")
            return

        targets = scanner.expand_targets(target)

        if not allow_public:
            for t in targets:
                if not scanner.is_private_or_localhost(t):
                    messagebox.showerror(
                        "Safety Block",
                        "Public scanning is disabled.\nEnable 'Allow public targets' only if you have permission."
                    )
                    return

        self.net_text.delete("1.0", "end")
        self.net_text.insert("end", "Running network scan...\n")
        self._set_net_busy(True)

        def worker_fn():
            report = {
                "meta": {
                    "target_input": target,
                    "targets_count": len(targets),
                    "ports_count": len(ports),
                    "timeout": timeout,
                    "workers": workers,
                    "public_scanning_enabled": allow_public,
                },
                "network_scan": []
            }
            for host in targets:
                host_result = scanner.scan_host_ports(host, ports, timeout=timeout, workers=workers)
                report["network_scan"].append(host_result)

            self.net_report = report

            def ui_done():
                self.net_text.delete("1.0", "end")
                self.net_text.insert("end", self._pretty(report))
                self._set_net_busy(False)

            self.after(0, ui_done)

        threading.Thread(target=worker_fn, daemon=True).start()

    def save_network_json(self):
        if not self.net_report:
            messagebox.showinfo("Info", "No network scan results to save yet.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            title="Save Network Report"
        )
        if not path:
            return

        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.net_report, f, indent=2, ensure_ascii=False)

        messagebox.showinfo("Saved", f"Saved to:\n{path}")

    # -------- Website Scan --------

    def start_website_scan(self):
        url = self.web_url.get().strip()
        allow_public = self.web_allow_public.get()

        if not url:
            messagebox.showerror("Error", "Please enter a website URL.")
            return

        try:
            timeout = float(self.web_timeout.get().strip())
        except Exception:
            messagebox.showerror("Error", "Timeout must be a number.")
            return

        # Safety check based on hostname resolution
        from urllib.parse import urlparse
        parsed = urlparse(url if url.startswith("http") else "http://" + url)
        host = parsed.hostname or ""
        if not allow_public and host and not scanner.is_private_or_localhost(host):
            messagebox.showerror(
                "Safety Block",
                "Website appears to be public.\nEnable 'Allow public targets' only if you have permission."
            )
            return

        self.web_text.delete("1.0", "end")
        self.web_text.insert("end", "Running website scan...\n")
        self._set_web_busy(True)

        def worker_fn():
            report = scanner.scan_website(
                url,
                timeout=max(timeout, 2.0),
                user_agent="EduScanner-GUI/1.0 (+educational use)",
                verify_tls=(not self.web_no_tls_verify.get())
            )
            self.web_report = report

            def ui_done():
                self.web_text.delete("1.0", "end")
                self.web_text.insert("end", self._pretty(report))
                self._set_web_busy(False)

            self.after(0, ui_done)

        threading.Thread(target=worker_fn, daemon=True).start()

    def save_website_json(self):
        if not self.web_report:
            messagebox.showinfo("Info", "No website scan results to save yet.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON files", "*.json")],
            title="Save Website Report"
        )
        if not path:
            return

        with open(path, "w", encoding="utf-8") as f:
            json.dump(self.web_report, f, indent=2, ensure_ascii=False)

        messagebox.showinfo("Saved", f"Saved to:\n{path}")

    def save_website_html(self):
        if not self.web_report:
            messagebox.showinfo("Info", "No website scan results to save yet.")
            return

        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML files", "*.html")],
            title="Save Website HTML Report"
        )
        if not path:
            return

        html = scanner.render_html_report({
            "website_scan": self.web_report
        })

        with open(path, "w", encoding="utf-8") as f:
            f.write(html)

        messagebox.showinfo("Saved", f"Saved to:\n{path}")


if __name__ == "__main__":
    app = ScannerGUI()
    app.mainloop()
