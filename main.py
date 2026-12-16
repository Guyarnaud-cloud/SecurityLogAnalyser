"""Entry point for the Security Log Analyser desktop application."""
import tkinter as tk
from tkinter import messagebox, filedialog, ttk
from pathlib import Path

from security.authentication import Authenticator
from security.analyser import LogAnalyser
from security.validator import validate_ip
from storage.file_storage import FileStorage
from storage.log_reader import read_log_file
from storage.audit_logger import AuditLogger

APP_DIR = Path(__file__).resolve().parent
DATA_DIR = APP_DIR / "storage"
REPORT_DIR = APP_DIR / "reports"


class SecurityLogApp:
    """Provide the graphical interface for analysing security logs."""

    def __init__(self, root):
        self.root = root
        self.root.title("Security Log Analyser")
        self.root.geometry("1050x680")
        self.root.minsize(850, 560)
        self.storage = FileStorage(DATA_DIR)
        self.auth = Authenticator(self.storage)
        self.audit = AuditLogger(DATA_DIR / "audit.log")
        self.analyser = LogAnalyser(threshold=5)
        self.records = []
        self.current_user = None
        self._show_login()

    def _clear(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def _show_login(self):
        self._clear()
        frame = ttk.Frame(self.root, padding=35)
        frame.pack(expand=True)
        ttk.Label(frame, text="SECURITY LOG ANALYSER",
                  font=("Segoe UI", 20, "bold")).pack(pady=(0, 8))
        ttk.Label(frame, text="Sign in to continue").pack(pady=(0, 20))
        ttk.Label(frame, text="Username").pack(anchor="w")
        username = ttk.Entry(frame, width=35)
        username.pack(pady=(3, 12))
        ttk.Label(frame, text="Password").pack(anchor="w")
        password = ttk.Entry(frame, width=35, show="*")
        password.pack(pady=(3, 16))

        def login():
            name, secret = username.get().strip(), password.get()
            if not name or not secret:
                messagebox.showwarning("Missing details", "Enter username and password.")
                return
            if self.auth.authenticate(name, secret):
                self.current_user = name
                self.audit.record(name, "LOGIN_SUCCESS")
                self._show_dashboard()
            else:
                self.audit.record(name, "LOGIN_FAILED")
                messagebox.showerror("Login failed", "Invalid username or password.")

        ttk.Button(frame, text="Login", command=login).pack(fill="x")
        ttk.Label(frame, text="First time? Run python setup_admin.py in the project folder.",
                  foreground="#555").pack(pady=(16, 0))
        password.bind("<Return>", lambda _event: login())

    def _show_dashboard(self):
        self._clear()
        top = ttk.Frame(self.root, padding=15)
        top.pack(fill="x")
        ttk.Label(top, text="Security Log Analyser",
                  font=("Segoe UI", 19, "bold")).pack(side="left")
        ttk.Label(top, text=f"Signed in: {self.current_user}").pack(side="right")
        controls = ttk.Frame(self.root, padding=(15, 0, 15, 10))
        controls.pack(fill="x")
        ttk.Button(controls, text="Open log file", command=self.open_log).pack(side="left", padx=(0, 8))
        ttk.Button(controls, text="Analyse logs", command=self.analyse).pack(side="left", padx=8)
        ttk.Button(controls, text="Export CSV", command=self.export_csv).pack(side="left", padx=8)
        ttk.Button(controls, text="Export JSON", command=self.export_json).pack(side="left", padx=8)
        ttk.Button(controls, text="View audit log", command=self.view_audit).pack(side="left", padx=8)
        ttk.Button(controls, text="Logout", command=self.logout).pack(side="right")

        stats = ttk.Frame(self.root, padding=15)
        stats.pack(fill="x")
        self.total_var = tk.StringVar(value="0")
        self.success_var = tk.StringVar(value="0")
        self.failed_var = tk.StringVar(value="0")
        self.suspicious_var = tk.StringVar(value="0")
        for title, var in [
            ("Total events", self.total_var), ("Successful", self.success_var),
            ("Failed", self.failed_var), ("Suspicious IPs", self.suspicious_var)
        ]:
            card = ttk.LabelFrame(stats, text=title, padding=12)
            card.pack(side="left", fill="x", expand=True, padx=5)
            ttk.Label(card, textvariable=var, font=("Segoe UI", 19, "bold")).pack()

        table_frame = ttk.LabelFrame(self.root, text="Suspicious IP addresses", padding=10)
        table_frame.pack(fill="both", expand=True, padx=20, pady=10)
        columns = ("ip", "failures", "status")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=12)
        self.tree.heading("ip", text="IP Address")
        self.tree.heading("failures", text="Failed Attempts")
        self.tree.heading("status", text="Detection")
        self.tree.column("ip", width=220)
        self.tree.column("failures", width=160, anchor="center")
        self.tree.column("status", width=220)
        self.tree.pack(fill="both", expand=True)
        self.status_var = tk.StringVar(value="Open a log file to begin.")
        ttk.Label(self.root, textvariable=self.status_var, relief="sunken", anchor="w").pack(fill="x", side="bottom")

    def open_log(self):
        path = filedialog.askopenfilename(
            title="Choose a security log",
            filetypes=[("Text files", "*.txt *.log"), ("All files", "*.*")]
        )
        if not path:
            return
        try:
            self.records = read_log_file(path)
            self.status_var.set(f"Loaded {len(self.records)} valid log records from {Path(path).name}")
            self.audit.record(self.current_user, f"OPEN_LOG:{Path(path).name}")
        except (OSError, UnicodeError, ValueError) as exc:
            messagebox.showerror("Cannot read file", str(exc))
            self.audit.record(self.current_user, "LOG_READ_ERROR")

    def analyse(self):
        if not self.records:
            messagebox.showwarning("No logs", "Open a log file containing valid records first.")
            return
        result = self.analyser.analyse(self.records)
        self.total_var.set(str(result["total_events"]))
        self.success_var.set(str(result["successful_logins"]))
        self.failed_var.set(str(result["failed_logins"]))
        self.suspicious_var.set(str(len(result["suspicious_ips"])))
        for item in self.tree.get_children():
            self.tree.delete(item)
        for ip, count in sorted(result["suspicious_ips"].items()):
            # Validate again before displaying an address in the report table.
            if validate_ip(ip):
                self.tree.insert("", "end", values=(ip, count, "Suspicious"))
        self.storage.save_json("last_analysis.json", result)
        self.last_result = result
        self.status_var.set("Analysis completed. Results saved in storage/last_analysis.json.")
        self.audit.record(self.current_user, "ANALYSE_LOGS")

    def export_csv(self):
        result = getattr(self, "last_result", None)
        if not result:
            messagebox.showinfo("No report", "Analyse a log file before exporting.")
            return
        REPORT_DIR.mkdir(exist_ok=True)
        path = filedialog.asksaveasfilename(
            defaultextension=".csv", initialdir=REPORT_DIR,
            filetypes=[("CSV files", "*.csv")]
        )
        if path:
            self.storage.export_suspicious_csv(path, result["suspicious_ips"])
            self.audit.record(self.current_user, "EXPORT_CSV")
            messagebox.showinfo("Export complete", f"CSV report saved:\n{path}")

    def export_json(self):
        result = getattr(self, "last_result", None)
        if not result:
            messagebox.showinfo("No report", "Analyse a log file before exporting.")
            return
        REPORT_DIR.mkdir(exist_ok=True)
        path = filedialog.asksaveasfilename(
            defaultextension=".json", initialdir=REPORT_DIR,
            filetypes=[("JSON files", "*.json")]
        )
        if path:
            self.storage.write_json_path(path, result)
            self.audit.record(self.current_user, "EXPORT_JSON")
            messagebox.showinfo("Export complete", f"JSON report saved:\n{path}")

    def view_audit(self):
        try:
            content = (DATA_DIR / "audit.log").read_text(encoding="utf-8")
        except OSError as exc:
            content = f"Could not read audit log: {exc}"
        window = tk.Toplevel(self.root)
        window.title("Audit log")
        window.geometry("750x450")
        box = tk.Text(window, wrap="none")
        box.pack(fill="both", expand=True)
        box.insert("1.0", content)
        box.configure(state="disabled")

    def logout(self):
        self.audit.record(self.current_user, "LOGOUT")
        self.current_user = None
        self._show_login()


if __name__ == "__main__":
    REPORT_DIR.mkdir(exist_ok=True)
    root = tk.Tk()
    SecurityLogApp(root)
    root.mainloop()
