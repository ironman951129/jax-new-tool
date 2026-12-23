#!/usr/bin/env python3
"""JAX User Tool — local diagnostics and consent-based security utilities."""
from __future__ import annotations

import csv
import hashlib
import ipaddress
import json
import re
import socket
import ssl
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from email.utils import parseaddr
from pathlib import Path
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP_TITLE = "JAX USER TOOL"
TIMEOUT = 5


def http_json(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": "JAX-User-Tool/1.0"})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as response:
        return json.loads(response.read(1_000_000).decode("utf-8"))


def valid_email(value: str) -> tuple[bool, str]:
    value = value.strip()
    if len(value) > 254 or not value:
        return False, "Email is empty or too long."
    parsed_name, parsed_addr = parseaddr(value)
    if parsed_name or parsed_addr != value or not re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+", value
    ):
        return False, "Invalid email format."
    domain = value.rsplit("@", 1)[1].lower()
    try:
        socket.getaddrinfo(domain, 25, type=socket.SOCK_STREAM)
        return True, f"Format valid. Domain resolves: {domain}"
    except socket.gaierror:
        return True, f"Format valid; domain did not resolve: {domain}"


def password_grade(password: str) -> tuple[str, list[str]]:
    tips = []
    score = 0
    if len(password) >= 12: score += 2
    elif len(password) >= 8: score += 1
    else: tips.append("Use at least 12 characters.")
    if re.search(r"[a-z]", password): score += 1
    else: tips.append("Add lowercase letters.")
    if re.search(r"[A-Z]", password): score += 1
    else: tips.append("Add uppercase letters.")
    if re.search(r"\d", password): score += 1
    else: tips.append("Add numbers.")
    if re.search(r"[^A-Za-z0-9]", password): score += 1
    else: tips.append("Add symbols.")
    if re.search(r"(.)\1{2,}", password): score -= 1; tips.append("Avoid repeated characters.")
    if password.lower() in {"password", "password123", "qwerty123", "admin123"}:
        score = 0
        tips.append("This is a commonly used password.")
    grade = "Strong" if score >= 5 else "Moderate" if score >= 3 else "Weak"
    return grade, tips


class JaxApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title(APP_TITLE)
        self.geometry("900x690")
        self.minsize(760, 580)
        self.configure(bg="#111827")
        self.results: list[dict[str, str]] = []
        self._style()
        self._build()

    def _style(self):
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("TFrame", background="#111827")
        style.configure("TLabel", background="#111827", foreground="#e5e7eb", font=("Arial", 10))
        style.configure("Title.TLabel", font=("Arial", 20, "bold"), foreground="#60a5fa")
        style.configure("TButton", padding=8, background="#2563eb", foreground="white")
        style.map("TButton", background=[("active", "#1d4ed8")])
        style.configure("TEntry", padding=7)
        style.configure("TNotebook", background="#111827", borderwidth=0)
        style.configure("TNotebook.Tab", padding=(12, 8), background="#1f2937", foreground="#e5e7eb")
        style.map("TNotebook.Tab", background=[("selected", "#2563eb")])

    def _build(self):
        header = ttk.Frame(self, padding=(20, 16))
        header.pack(fill="x")
        ttk.Label(header, text="JAX USER TOOL", style="Title.TLabel").pack(anchor="w")
        ttk.Label(header, text="Privacy-conscious information checks and security diagnostics").pack(anchor="w", pady=(4, 0))
        note = tk.Label(self, text="Use only on systems and accounts you own or are authorized to test. No password capture or account intrusion.",
                        bg="#1e293b", fg="#fbbf24", anchor="w", padx=12, pady=8)
        note.pack(fill="x", padx=20, pady=(0, 10))

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=20, pady=(0, 12))
        self._tab_email()
        self._tab_phone()
        self._tab_ip()
        self._tab_password()
        self._tab_network()
        self._tab_url()
        self._tab_reports()

        self.output = tk.Text(self, height=8, bg="#0b1220", fg="#d1d5db",
                              insertbackground="white", relief="flat", wrap="word",
                              font=("Consolas", 9))
        self.output.pack(fill="both", expand=False, padx=20, pady=(0, 18))
        self.log("JAX ready. Choose a tool above.")

    def _make_tab(self, name):
        frame = ttk.Frame(self.tabs, padding=16)
        self.tabs.add(frame, text=name)
        return frame

    def _entry(self, parent, label, show=None):
        ttk.Label(parent, text=label).pack(anchor="w", pady=(8, 3))
        entry = ttk.Entry(parent, show=show)
        entry.pack(fill="x")
        return entry

    def _button(self, parent, text, command):
        ttk.Button(parent, text=text, command=command).pack(anchor="w", pady=12)

    def log(self, text):
        stamp = datetime.now().strftime("%H:%M:%S")
        self.output.insert("end", f"[{stamp}] {text}\n")
        self.output.see("end")

    def record(self, category, subject, result):
        self.results.append({"time": datetime.now(timezone.utc).isoformat(),
                             "category": category, "subject": subject, "result": result})
        self.log(f"{category}: {result}")

    def _tab_email(self):
        f = self._make_tab("Email")
        e = self._entry(f, "Email address (format + domain DNS check)")
        def run():
            ok, msg = valid_email(e.get())
            self.record("Email", e.get(), msg)
            messagebox.showinfo("Email check", msg if ok else msg)
        self._button(f, "Validate email", run)

    def _tab_phone(self):
        f = self._make_tab("Mobile")
        e = self._entry(f, "Phone number with country code (e.g. +919876543210)")
        ttk.Label(f, text="Checks numbering-plan validity only; it cannot identify the owner or reveal private records.",
                  wraplength=760).pack(anchor="w", pady=8)
        def run():
            raw = e.get().strip()
            try:
                import phonenumbers
                number = phonenumbers.parse(raw, None)
                valid = phonenumbers.is_valid_number(number)
                desc = f"Valid: {valid}; country: {phonenumbers.region_code_for_number(number)}; international: {phonenumbers.format_number(number, phonenumbers.PhoneNumberFormat.INTERNATIONAL)}"
            except ImportError:
                desc = "Install optional dependency: pip install phonenumbers"
            except Exception as ex:
                desc = f"Could not parse number: {ex}"
            self.record("Mobile", raw, desc)
            messagebox.showinfo("Mobile check", desc)
        self._button(f, "Check number", run)

    def _tab_ip(self):
        f = self._make_tab("IP")
        e = self._entry(f, "IP address (leave blank for this device's public IP)")
        def run():
            value = e.get().strip()
            try:
                if not value:
                    data = http_json("https://ipapi.co/json/")
                    result = "Public IP: {ip}\\nLocation estimate: {city}, {region}, {country_name}\\nOrganization: {org}".format(
                        ip=data.get("ip", "unknown"), city=data.get("city", "unknown"),
                        region=data.get("region", "unknown"), country_name=data.get("country_name", "unknown"),
                        org=data.get("org", "unknown"))
                    subject = "my public IP"
                else:
                    addr = ipaddress.ip_address(value)
                    if addr.is_private or addr.is_loopback or addr.is_link_local:
                        result = f"{addr} is a private/local address; public geolocation is not applicable."
                    else:
                        data = http_json(f"https://ipapi.co/{urllib.parse.quote(value)}/json/")
                        result = f"IP: {data.get('ip')}\\nApprox. location: {data.get('city')}, {data.get('region')}, {data.get('country_name')}\\nOrganization: {data.get('org')}"
                    subject = value
                self.record("IP lookup", subject, result.replace("\\n", " | "))
                messagebox.showinfo("IP lookup", result)
            except Exception as ex:
                messagebox.showerror("IP lookup failed", str(ex))
        self._button(f, "Lookup IP", run)

    def _tab_password(self):
        f = self._make_tab("Password")
        e = self._entry(f, "Password to check (processed locally; never transmitted)", show="•")
        def strength():
            grade, tips = password_grade(e.get())
            result = grade + (". " + " ".join(tips) if tips else ". Good length and character variety.")
            self.record("Password strength", "local input", result)
            messagebox.showinfo("Password strength", result)
        self._button(f, "Check strength", strength)
        ttk.Label(f, text="Hash a password locally (SHA-256 is for integrity demos, not password storage).",
                  wraplength=760).pack(anchor="w", pady=(12, 0))
        def hash_it():
            digest = hashlib.sha256(e.get().encode()).hexdigest()
            self.record("SHA-256 demo hash", "local input", digest)
            messagebox.showinfo("SHA-256", digest)
        self._button(f, "Generate SHA-256 hash", hash_it)

    def _tab_network(self):
        f = self._make_tab("Network")
        ttk.Label(f, text="Wi-Fi scan uses NetworkManager (nmcli) on Linux. Port scan is limited to one host you administer.",
                  wraplength=760).pack(anchor="w")
        self._button(f, "Scan nearby Wi-Fi names", self.wifi_scan)
        host = self._entry(f, "Host/IP you own (for a small TCP port check)")
        ports = self._entry(f, "Ports, comma-separated (default: 22,80,443)")
        ports.insert(0, "22,80,443")
        def scan():
            target = host.get().strip()
            try:
                ipaddress.ip_address(socket.gethostbyname(target))
                selected = [int(x.strip()) for x in ports.get().split(",") if x.strip()]
                if not selected or len(selected) > 20 or any(p < 1 or p > 65535 for p in selected):
                    raise ValueError("Enter 1–20 valid ports (1–65535).")
                found = []
                for port in selected:
                    with socket.socket() as sock:
                        sock.settimeout(0.7)
                        if sock.connect_ex((target, port)) == 0:
                            found.append(port)
                result = f"Open ports: {found if found else 'none detected'}"
                self.record("TCP check", target, result)
            except Exception as ex:
                messagebox.showerror("TCP check", str(ex))
        self._button(f, "Check selected TCP ports", scan)

    def wifi_scan(self):
        try:
            cp = subprocess.run(["nmcli", "-f", "SSID,BSSID,SECURITY,SIGNAL", "device", "wifi", "list"],
                                capture_output=True, text=True, timeout=12, check=True)
            self.record("Wi-Fi scan", "nearby broadcast networks", cp.stdout.strip()[:3000])
        except FileNotFoundError:
            self.log("Wi-Fi scan requires nmcli (NetworkManager), available on many Linux systems.")
        except Exception as ex:
            self.log(f"Wi-Fi scan failed: {ex}")

    def _tab_url(self):
        f = self._make_tab("URL / TLS")
        e = self._entry(f, "Website URL (https://example.com)")
        def run():
            raw = e.get().strip()
            try:
                parsed = urllib.parse.urlparse(raw)
                if parsed.scheme not in ("http", "https") or not parsed.hostname:
                    raise ValueError("Enter a full http:// or https:// URL.")
                req = urllib.request.Request(raw, method="HEAD", headers={"User-Agent": "JAX-User-Tool/1.0"})
                with urllib.request.urlopen(req, timeout=TIMEOUT) as r:
                    headers = dict(r.headers.items())
                    status = r.status
                result = f"HTTP status: {status}\\nServer: {headers.get('Server', 'not disclosed')}\\nContent-Type: {headers.get('Content-Type', 'unknown')}"
                if parsed.scheme == "https":
                    with socket.create_connection((parsed.hostname, parsed.port or 443), timeout=TIMEOUT) as sock:
                        with ssl.create_default_context().wrap_socket(sock, server_hostname=parsed.hostname) as ssock:
                            cert = ssock.getpeercert()
                            result += f"\\nTLS: {ssock.version()}\\nCertificate subject: {cert.get('subject', 'unknown')}"
                self.record("URL/TLS", raw, result.replace("\\n", " | "))
                messagebox.showinfo("URL check", result)
            except Exception as ex:
                messagebox.showerror("URL check failed", str(ex))
        self._button(f, "Check HTTP headers and TLS", run)

    def _tab_reports(self):
        f = self._make_tab("Reports")
        ttk.Label(f, text="Export results recorded during this session. Password contents are never included.",
                  wraplength=760).pack(anchor="w")
        self._button(f, "Export CSV report", self.export_csv)
        self._button(f, "Export TXT report", self.export_txt)

    def export_csv(self):
        path = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not path: return
        with open(path, "w", newline="", encoding="utf-8") as fp:
            writer = csv.DictWriter(fp, fieldnames=["time", "category", "subject", "result"])
            writer.writeheader()
            writer.writerows(self.results)
        self.log(f"CSV report saved: {path}")

    def export_txt(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", filetypes=[("Text", "*.txt")])
        if not path: return
        with open(path, "w", encoding="utf-8") as fp:
            for row in self.results:
                fp.write(f"{row['time']} | {row['category']} | {row['subject']} | {row['result']}\\n")
        self.log(f"TXT report saved: {path}")


if __name__ == "__main__":
    JaxApp().mainloop()
