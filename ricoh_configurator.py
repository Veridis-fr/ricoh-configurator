import tkinter as tk
from tkinter import ttk, messagebox
import threading
import socket
import ipaddress
import requests
from requests.auth import HTTPBasicAuth, HTTPDigestAuth
import urllib3
import re
import time
import os
import base64
from urllib.parse import unquote, urlencode

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

BG       = "#0f1117"
PANEL    = "#1a1d27"
ACCENT   = "#00c8ff"
ACCENT2  = "#0077ff"
GREEN    = "#00e676"
RED      = "#ff4444"
ORANGE   = "#ff9800"
TEXT     = "#e8eaf6"
TEXT_DIM = "#7986cb"
BORDER   = "#2a2d3e"

def get_local_network():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        prefix = ".".join(local_ip.split(".")[:3])
        return local_ip, prefix
    except:
        return None, None

def check_port(ip, port=443, timeout=1):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((str(ip), port))
        sock.close()
        return result == 0
    except:
        return False

def is_ricoh(ip, login="admin", password="admin"):
    for scheme in ["https", "http"]:
        for auth in [HTTPBasicAuth(login, password), None]:
            try:
                r = requests.get(f"{scheme}://{ip}/web/entry.html",
                                 auth=auth, timeout=3, verify=False, allow_redirects=True)
                body = r.text.lower()
                if any(k in body for k in ["ricoh", "savin", "lanier", "web image monitor", "webimgmon"]):
                    return True, scheme
            except:
                pass
    return False, None


class RicohSession:
    """Session authentifiée Web Monitor Ricoh IMC — reconstruite depuis exe fonctionnel."""

    def __init__(self, ip, scheme="https", login="admin", password="admin"):
        self.ip       = ip
        self.scheme   = scheme
        self.login    = login
        self.password = password
        self.session  = requests.Session()
        self.session.verify = False
        self.session.cookies.set("cookieOnOffChecker", "on")
        self._auth_method = "?"
        self._lang = "fr"

    def authenticate(self):
        """Auth Ricoh IMC — version exacte de l'exe fonctionnel.

        URLs : login.cgi uniquement (fr + en), pas authForm.cgi.
        Succès : 'mainFrame' dans la réponse (allow_redirects=True).
        """
        wim_token  = ""
        login_url  = None

        # Exactement les 2 URLs du binaire fonctionnel
        login_pages = [
            f"https://{self.ip}/web/guest/fr/websys/webArch/login.cgi",
            f"https://{self.ip}/web/guest/en/websys/webArch/login.cgi",
        ]

        for url in login_pages:
            try:
                r = self.session.get(url, timeout=5, verify=False, allow_redirects=True)
                if r.status_code == 200:
                    # 3 patterns pour wimToken — exactement ceux du binaire
                    m = re.search(r'wimToken["\s]+value=["\s]+([0-9]+)', r.text)
                    if not m:
                        m = re.search(r'name=["\']wimToken["\'][^>]+value=["\']([^"\']+)["\']', r.text)
                    if not m:
                        m = re.search(r'wimToken.*?(\d{8,})', r.text)
                    if m:
                        wim_token = m.group(1)
                    login_url = url
                    self._lang = "fr" if "/fr/" in r.url else "en"
                    break
            except:
                continue

        if not login_url:
            login_url = login_pages[0]

        # Essayer plusieurs credentials
        creds = list(dict.fromkeys([
            (self.login, self.password),
            (self.login, ""),
            ("admin", "admin"),
            ("admin", ""),
        ]))

        for (try_login, try_pass) in creds:
            try:
                b64_login    = base64.b64encode(try_login.encode()).decode()
                b64_password = base64.b64encode(try_pass.encode()).decode()
                payload = {
                    "wimToken":      wim_token,
                    "userid_work":   "",
                    "userid":        b64_login,
                    "password_work": "",
                    "password":      b64_password,
                    "open":          "",
                }
                # allow_redirects=True — comme dans le binaire fonctionnel
                r = self.session.post(login_url, data=payload, timeout=8,
                                      verify=False, allow_redirects=True)

                # Succès = 'mainFrame' dans la réponse (comme dans le binaire)
                if "mainFrame" in r.text or "mainFrame" in r.url:
                    self.login    = try_login
                    self.password = try_pass
                    self._auth_method = f"ricoh_imc_base64 (token={wim_token[:8]}...)"
                    return True

            except:
                pass

        # Fallback HTTPBasicAuth
        for auth_cls in [HTTPBasicAuth, HTTPDigestAuth]:
            try:
                auth = auth_cls(self.login, self.password)
                r = self.session.get(f"https://{self.ip}/web/entry.html",
                                     auth=auth, timeout=5, verify=False)
                if r.status_code == 200 and "ricoh" in r.text.lower():
                    self.session.auth = auth
                    self._auth_method = "httpauth_fallback"
                    return True
            except:
                pass

        return False

    def get_dhcp_status(self):
        """Détecte DHCP ou Fixe depuis getTcp.cgi."""
        for lang in [self._lang, "en", "fr"]:
            try:
                url = f"https://{self.ip}/web/entry/{lang}/websys/netw/getTcp.cgi"
                r = self.session.get(url, timeout=5, verify=False)
                if r.status_code != 200:
                    continue
                m = re.search(
                    r'name=["\']dhcpAvailable["\'][^>]+value=["\']([^"\']+)["\'][^>]*checked',
                    r.text, re.IGNORECASE)
                if not m:
                    m = re.search(
                        r'value=["\']([^"\']+)["\'][^>]*name=["\']dhcpAvailable["\'][^>]*checked',
                        r.text, re.IGNORECASE)
                if m:
                    return "🔄 DHCP" if m.group(1).lower() == "true" else "📌 Fixe"
            except:
                pass
        return "❓ Inconnu"

    def set_static_ip(self, new_ip, mask, gateway, dns1, dns2=""):
        """Configure IP fixe via setTcp.cgi — version exacte du binaire fonctionnel."""
        lang = self._lang
        base_netw = f"https://{self.ip}/web/entry/{lang}/websys/netw"
        get_url   = f"{base_netw}/getTcp.cgi"
        set_url   = f"{base_netw}/setTcp.cgi"

        try:
            # Étape 1 : GET getTcp.cgi pour récupérer les tokens
            headers_get = {
                "Referer": f"https://{self.ip}/web/entry/{lang}/websys/webArch/mainFrame.cgi"
            }
            r = self.session.get(get_url, timeout=6, verify=False, headers=headers_get)
            if r.status_code != 200:
                return False, f"getTcp.cgi → HTTP {r.status_code}"

            # wimToken — 3 patterns comme dans le binaire
            wim_token = ""
            m = re.search(r'wimToken.*?(\d{6,})', r.text)
            if m:
                wim_token = m.group(1)

            # accessConf — 2 patterns comme dans le binaire
            access_conf = ""
            m2 = re.search(r'name=["\']accessConf["\'][^>]+value=["\']([^"\']*)["\']', r.text)
            if m2:
                access_conf = unquote(m2.group(1))
            if not access_conf:
                m2b = re.search(r'accessConf[^=]*=[^"\']*["\']([A-Za-z0-9+/=%]+)["\']', r.text)
                if m2b:
                    access_conf = unquote(m2b.group(1))

            # hostName
            host_name = ""
            m3 = re.search(r'name=["\']hostName["\'][^>]+value=["\']([^"\']*)["\']', r.text)
            if m3:
                host_name = m3.group(1)

            # Étape 2 : construire le payload avec urlencode — comme dans le binaire
            payload_fields = [
                ("wimToken",             wim_token),
                ("accessConf",           access_conf),
                ("hostName",             host_name),
                ("dhcpv6Available",      "false"),
                ("dhcpAvailable",        "false"),      # false = IP fixe (Specify)
                ("dhcpDomainNameSelect", "1"),
                ("nvDomainName",         ""),
                ("nvIpAddress",          new_ip),
                ("nvSubnetMask",         mask),
                ("ddnsAvailable",        "true"),
                ("winsAvailable",        "true"),
                ("nvWinsServers",        "0.0.0.0"),
                ("nvWinsServers",        "0.0.0.0"),
                ("llmnr",                "true"),
                ("nvScopeID",            ""),
                ("nvDefaultGateway",     gateway),
                ("dhcpDnsServerSelect",  "1"),
                ("dnsServers",           dns1),
                ("dnsServers",           dns2 if dns2 else "0.0.0.0"),
                ("dnsServers",           "0.0.0.0"),
                ("lpr",                  "true"),
                ("rsh",                  "true"),
                ("diprint",              "true"),
                ("diprintTimeOut",       "60"),
                ("ftp",                  "true"),
                ("wsDeviceAvailable",    "false"),
                ("wsPrinterAvailable",   "false"),
                ("wsScannerAvailable",   "false"),
                ("wsEncrypt",            "false"),
                ("ipp",                  "true"),
                ("ippTimeOut",           "900"),
                ("hpp",                  "true"),
            ]

            headers_post = {
                "Referer":      get_url,
                "Content-Type": "application/x-www-form-urlencoded",
            }

            # allow_redirects=True comme dans le binaire fonctionnel
            r2 = self.session.post(set_url, data=payload_fields,
                                   headers=headers_post, timeout=10,
                                   verify=False, allow_redirects=True)

            if r2.status_code in [200, 302]:
                return True, f"OK via {set_url} (HTTP {r2.status_code})"
            return False, f"{set_url} → HTTP {r2.status_code}"

        except Exception as e:
            return False, str(e)


class RicohApp(tk.Tk):

    def __init__(self):
        super().__init__()
        self.title("Ricoh IP Configurator")
        self.geometry("880x720")
        self.minsize(760, 600)
        self.configure(bg=BG)
        self.resizable(True, True)

        self.local_ip, self.prefix = get_local_network()
        self.found_devices   = []
        self.selected_device = None
        self.scan_thread     = None
        self.stop_scan       = threading.Event()

        self._build_ui()
        self._update_network_info()

    def _build_ui(self):
        self.font_label = ("Consolas", 9)
        self.font_mono  = ("Consolas", 10)

        hdr = tk.Frame(self, bg=BG, pady=14)
        hdr.pack(fill="x", padx=20)

        self.logo_img = None
        try:
            from PIL import Image as PILImage, ImageTk
            logo_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.png")
            if os.path.exists(logo_path):
                img = PILImage.open(logo_path)
                img = img.resize((40, 40), PILImage.LANCZOS)
                self.logo_img = ImageTk.PhotoImage(img)
                tk.Label(hdr, image=self.logo_img, bg=BG).pack(side="left", padx=(0,10))
        except:
            pass

        tk.Label(hdr, text="◈ RICOH", font=("Consolas", 20, "bold"), bg=BG, fg=ACCENT).pack(side="left")
        tk.Label(hdr, text=" IP CONFIGURATOR", font=("Consolas", 20), bg=BG, fg=TEXT).pack(side="left")
        self.lbl_localip = tk.Label(hdr, text="", font=self.font_label, bg=BG, fg=TEXT_DIM)
        self.lbl_localip.pack(side="right")
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x", padx=20)

        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True, padx=20, pady=10)
        body.columnconfigure(0, weight=1)
        body.columnconfigure(1, weight=1)
        body.rowconfigure(1, weight=1)

        self._build_scan_panel(body)
        self._build_config_panel(body)
        self._build_device_list(body)
        self._build_log(body)

    def _card(self, parent, title, row, col, rowspan=1, colspan=1):
        f = tk.Frame(parent, bg=PANEL, highlightbackground=BORDER, highlightthickness=1)
        f.grid(row=row, column=col, rowspan=rowspan, columnspan=colspan,
               sticky="nsew", padx=5, pady=5)
        tk.Label(f, text=f"  {title}", font=("Consolas", 9, "bold"),
                 bg=PANEL, fg=ACCENT, anchor="w").pack(fill="x", pady=(8,2), padx=8)
        tk.Frame(f, bg=BORDER, height=1).pack(fill="x", padx=8)
        return f

    def _entry(self, parent, label, default="", width=18):
        row = tk.Frame(parent, bg=PANEL)
        row.pack(fill="x", padx=12, pady=3)
        tk.Label(row, text=label, font=self.font_label, bg=PANEL,
                 fg=TEXT_DIM, width=16, anchor="w").pack(side="left")
        var = tk.StringVar(value=default)
        tk.Entry(row, textvariable=var, font=self.font_mono,
                 bg="#0d0f1a", fg=TEXT, insertbackground=ACCENT,
                 bd=0, highlightbackground=BORDER, highlightthickness=1,
                 width=width).pack(side="left", fill="x", expand=True)
        return var

    def _btn(self, parent, text, cmd, color):
        return tk.Button(parent, text=text, command=cmd,
                         font=("Consolas", 10, "bold"),
                         bg=color, fg="white" if color != GREEN else "#000",
                         activebackground=color, relief="flat",
                         padx=12, pady=6, cursor="hand2", bd=0)

    def _build_scan_panel(self, parent):
        card = self._card(parent, "SCANNER LE RÉSEAU", 0, 0)
        inner = tk.Frame(card, bg=PANEL)
        inner.pack(fill="x", padx=12, pady=8)

        row = tk.Frame(inner, bg=PANEL)
        row.pack(fill="x", pady=3)
        tk.Label(row, text="Réseau :", font=self.font_label, bg=PANEL,
                 fg=TEXT_DIM, width=16, anchor="w").pack(side="left")
        self.var_prefix = tk.StringVar(value=self.prefix or "192.168.1")
        tk.Entry(row, textvariable=self.var_prefix, font=self.font_mono,
                 bg="#0d0f1a", fg=TEXT, insertbackground=ACCENT,
                 bd=0, highlightbackground=BORDER, highlightthickness=1,
                 width=18).pack(side="left")
        tk.Label(row, text=".1-254", font=self.font_label, bg=PANEL, fg=TEXT_DIM).pack(side="left", padx=4)

        self.var_login = self._entry(inner, "Login admin :", "admin", 12)
        self.var_pass  = self._entry(inner, "Mot de passe :", "admin", 12)

        btn_row = tk.Frame(card, bg=PANEL)
        btn_row.pack(fill="x", padx=12, pady=8)
        self.btn_scan = self._btn(btn_row, "⟳  SCANNER", self._start_scan, ACCENT2)
        self.btn_scan.pack(side="left", padx=(0,6))
        self._btn(btn_row, "✕  STOP", self._stop_scan, "#555").pack(side="left")

        self.progress = ttk.Progressbar(card, mode="indeterminate")
        style = ttk.Style()
        style.theme_use("default")
        style.configure("TProgressbar", troughcolor=PANEL, background=ACCENT, thickness=4)
        self.progress.pack(fill="x", padx=12, pady=(0,8))

    def _build_config_panel(self, parent):
        card = self._card(parent, "CONFIGURER IP FIXE", 0, 1)
        inner = tk.Frame(card, bg=PANEL)
        inner.pack(fill="x", padx=12, pady=8)

        self.var_target_ip = self._entry(inner, "IP cible :", "", 16)
        self.var_mask      = self._entry(inner, "Masque :", "255.255.255.0", 16)
        self.var_gateway   = self._entry(inner, "Passerelle :", "", 16)
        self.var_dns1      = self._entry(inner, "DNS primaire :", "", 16)
        self.var_dns2      = self._entry(inner, "DNS secondaire :", "", 16)

        tk.Label(card, text="💡 Cliquer sur une machine pour pré-remplir",
                 font=self.font_label, bg=PANEL, fg=TEXT_DIM).pack(anchor="w", padx=12)

        self.btn_apply = self._btn(card, "▶  APPLIQUER (machine sélectionnée)", self._apply_config, GREEN)
        self.btn_apply.pack(fill="x", padx=12, pady=(10,4))

        tk.Frame(card, bg=BORDER, height=1).pack(fill="x", padx=12, pady=2)

        self.btn_apply_all = self._btn(card, "⚡  CONFIGURER TOUTES LES MACHINES", self._apply_all, ORANGE)
        self.btn_apply_all.pack(fill="x", padx=12, pady=(4,4))

        tk.Label(card, text="⚠ Attribue .100 / .150 / .200 dans l'ordre",
                 font=self.font_label, bg=PANEL, fg=TEXT_DIM).pack(anchor="w", padx=12, pady=(0,8))

    def _build_device_list(self, parent):
        card = self._card(parent, "MACHINES TROUVÉES", 1, 0, colspan=2)
        parent.rowconfigure(1, weight=1)

        cols = ("ip", "statut", "suggestion", "port")
        self.tree = ttk.Treeview(card, columns=cols, show="headings", selectmode="browse", height=6)
        style = ttk.Style()
        style.configure("Treeview", background=PANEL, foreground=TEXT,
                        fieldbackground=PANEL, rowheight=26, font=("Consolas", 10))
        style.configure("Treeview.Heading", background="#1e2130", foreground=ACCENT,
                        font=("Consolas", 9, "bold"))
        style.map("Treeview", background=[("selected", ACCENT2)])

        for col, txt, w in [("ip","Adresse IP",160), ("statut","Statut",130),
                              ("suggestion","IP suggérée",280), ("port","Proto",80)]:
            self.tree.heading(col, text=txt)
            self.tree.column(col, width=w, anchor="w")

        sb = tk.Scrollbar(card, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True, padx=(8,0), pady=8)
        sb.pack(side="right", fill="y", pady=8, padx=(0,8))
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

    def _build_log(self, parent):
        card = self._card(parent, "JOURNAL", 2, 0, colspan=2)
        parent.rowconfigure(2, minsize=130)
        self.log_text = tk.Text(card, height=6, bg="#080a10", fg=TEXT_DIM,
                                font=("Consolas", 9), bd=0, wrap="word",
                                insertbackground=ACCENT, state="disabled")
        self.log_text.pack(fill="both", expand=True, padx=8, pady=8)
        self.log_text.tag_config("ok",   foreground=GREEN)
        self.log_text.tag_config("err",  foreground=RED)
        self.log_text.tag_config("info", foreground=ACCENT)
        self.log_text.tag_config("warn", foreground=ORANGE)

    def _log(self, msg, tag=""):
        def _do():
            self.log_text.configure(state="normal")
            self.log_text.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n", tag)
            self.log_text.see("end")
            self.log_text.configure(state="disabled")
        self.after(0, _do)

    def _update_network_info(self):
        if self.local_ip:
            self.lbl_localip.config(text=f"IP locale : {self.local_ip}")
            if self.prefix:
                self.var_gateway.set(f"{self.prefix}.1")
                self.var_dns1.set(f"{self.prefix}.1")

    def _start_scan(self):
        if self.scan_thread and self.scan_thread.is_alive():
            return
        self.stop_scan.clear()
        self.found_devices.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.progress.start(10)
        self.btn_scan.config(state="disabled")
        self._log("Démarrage du scan réseau...", "info")
        self.scan_thread = threading.Thread(target=self._scan_worker, daemon=True)
        self.scan_thread.start()

    def _stop_scan(self):
        self.stop_scan.set()
        self._log("Scan interrompu.", "warn")

    def _scan_worker(self):
        prefix = self.var_prefix.get().strip()
        login  = self.var_login.get().strip()
        pwd    = self.var_pass.get().strip()
        self._log(f"Scan de {prefix}.1 à {prefix}.254 ...", "info")

        results = []
        lock = threading.Lock()

        def check_ip(i):
            if self.stop_scan.is_set():
                return
            ip = f"{prefix}.{i}"
            if not check_port(ip, 443, timeout=1) and not check_port(ip, 80, timeout=1):
                return
            found, scheme = is_ricoh(ip, login, pwd)
            if not found:
                return

            dhcp_status = "❓"
            sess = RicohSession(ip, scheme or "https", login, pwd)
            if sess.authenticate():
                dhcp_status = sess.get_dhcp_status()

            # IPs suggérées : .100, .150, .200 — comme dans le binaire
            net = ".".join(ip.split(".")[:3])
            suggested = f"{net}.100"
            for last in [100, 150, 200]:
                candidate = f"{net}.{last}"
                if not check_port(candidate, 443, timeout=0.4) and not check_port(candidate, 80, timeout=0.4):
                    suggested = candidate
                    break

            entry = {"ip": ip, "scheme": scheme or "https", "suggested": suggested,
                     "dhcp_status": dhcp_status, "login": login, "password": pwd}
            with lock:
                results.append(entry)
                self._log(f"Ricoh : {ip}  [{dhcp_status}]  → suggéré : {suggested}", "ok")
                self.after(0, lambda e=entry: self._add_device_row(e))

        threads = []
        for i in range(1, 255):
            t = threading.Thread(target=check_ip, args=(i,), daemon=True)
            t.start()
            threads.append(t)
            if len([x for x in threads if x.is_alive()]) >= 50:
                time.sleep(0.05)
        for t in threads:
            t.join()

        self.found_devices = results
        count = len(results)
        self._log(f"Scan terminé. {count} Ricoh trouvé(s).", "ok" if count else "warn")
        self.after(0, lambda: self.progress.stop())
        self.after(0, lambda: self.btn_scan.config(state="normal"))

    def _add_device_row(self, entry):
        self.tree.insert("", "end",
            values=(entry["ip"], entry["dhcp_status"],
                    f"Suggéré : {entry['suggested']}", entry["scheme"].upper()),
            iid=entry["ip"])

    def _on_select(self, _):
        sel = self.tree.selection()
        if not sel:
            return
        ip = sel[0]
        entry = next((d for d in self.found_devices if d["ip"] == ip), None)
        if not entry:
            return
        self.selected_device = entry
        self.var_target_ip.set(entry["suggested"])
        prefix = ".".join(entry["ip"].split(".")[:3])
        if not self.var_gateway.get():
            self.var_gateway.set(f"{prefix}.1")
        if not self.var_dns1.get():
            self.var_dns1.set(f"{prefix}.1")
        self._log(f"Sélectionné : {ip}  (IP suggérée : {entry['suggested']})", "info")

    def _apply_config(self):
        if not self.selected_device:
            messagebox.showwarning("Attention", "Sélectionnez une machine dans la liste.")
            return
        new_ip  = self.var_target_ip.get().strip()
        mask    = self.var_mask.get().strip()
        gateway = self.var_gateway.get().strip()
        dns1    = self.var_dns1.get().strip()
        dns2    = self.var_dns2.get().strip()

        for label, val in [("IP cible", new_ip), ("Masque", mask),
                            ("Passerelle", gateway), ("DNS", dns1)]:
            try:
                ipaddress.ip_address(val)
            except:
                messagebox.showerror("Erreur", f"{label} invalide : {val}")
                return

        self.btn_apply.config(state="disabled", text="⏳ Application...")

        def worker():
            dev = self.selected_device
            self._log(f"Connexion à {dev['ip']} ...", "info")
            sess = RicohSession(dev["ip"], dev["scheme"], dev["login"], dev["password"])
            if not sess.authenticate():
                self._log("❌ Échec authentification. Vérifiez login/mot de passe.", "err")
                self.after(0, lambda: self.btn_apply.config(
                    state="normal", text="▶  APPLIQUER (machine sélectionnée)"))
                return
            self._log(f"✓ Authentifié ({sess._auth_method}). Envoi de la configuration réseau...", "info")
            ok, msg = sess.set_static_ip(new_ip, mask, gateway, dns1, dns2)
            if ok:
                self._log(f"✅ IP fixe appliquée : {new_ip}", "ok")
                self._log("Le copieur va redémarrer son interface réseau. Patientez 30s.", "warn")
                self.after(0, lambda: messagebox.showinfo("Succès",
                    f"IP fixe configurée !\n\nNouvelle IP : {new_ip}\n\n"
                    f"Reconnectez-vous dans 30 secondes."))
                self.after(0, lambda: self.tree.set(dev["ip"], "statut", f"✅ {new_ip}"))
            else:
                self._log(f"❌ Échec : {msg}", "err")
                self.after(0, lambda: messagebox.showerror("Erreur",
                    f"Échec configuration.\n\n{msg}\n\n"
                    f"Essayez manuellement : https://{dev['ip']}"))
            self.after(0, lambda: self.btn_apply.config(
                state="normal", text="▶  APPLIQUER (machine sélectionnée)"))

        threading.Thread(target=worker, daemon=True).start()

    def _apply_all(self):
        if not self.found_devices:
            messagebox.showwarning("Attention", "Aucune machine trouvée. Lancez un scan d'abord.")
            return
        mask    = self.var_mask.get().strip()
        gateway = self.var_gateway.get().strip()
        dns1    = self.var_dns1.get().strip()
        dns2    = self.var_dns2.get().strip()

        for label, val in [("Masque", mask), ("Passerelle", gateway), ("DNS", dns1)]:
            try:
                ipaddress.ip_address(val)
            except:
                messagebox.showerror("Erreur", f"{label} invalide : {val}\nVeuillez remplir les champs de configuration.")
                return

        used_ips    = []
        assignments = []
        for dev in self.found_devices:
            net = ".".join(dev["ip"].split(".")[:3])
            assigned = None
            for last in [100, 150, 200]:
                candidate = f"{net}.{last}"
                if candidate not in used_ips and not check_port(candidate, 443, timeout=0.5):
                    assigned = candidate
                    used_ips.append(candidate)
                    break
            if not assigned:
                self._log(f"⚠ Pas d'IP disponible (.100/.150/.200) pour {dev['ip']}", "warn")
                continue
            assignments.append((dev, assigned))

        if not assignments:
            messagebox.showerror("Erreur", "Impossible d'attribuer des IPs libres.")
            return

        lines = "\n".join([f"  {d['ip']}  →  {ip}" for d, ip in assignments])
        if not messagebox.askyesno("Confirmer",
            f"Configurer {len(assignments)} machine(s) ?\n\n{lines}\n\n"
            f"Masque : {mask}\nPasserelle : {gateway}\nDNS : {dns1}\n\n"
            f"Toutes les machines prendront .100 / .150 / .200 dans l'ordre de découverte."):
            return

        self.btn_apply_all.config(state="disabled", text="⏳ En cours...")
        self.btn_apply.config(state="disabled")

        def worker_all():
            total    = len(assignments)
            ok_count = 0
            for idx, (dev, new_ip) in enumerate(assignments, 1):
                self._log(f"[{idx}/{total}] {dev['ip']} → {new_ip} ...", "info")
                sess = RicohSession(dev["ip"], dev["scheme"], dev["login"], dev["password"])
                if not sess.authenticate():
                    self._log(f"  ❌ Auth échouée sur {dev['ip']}. Vérifiez login/mot de passe.", "err")
                    self.after(0, lambda d=dev: self.tree.set(d["ip"], "statut", "❌ Auth échouée"))
                    continue
                ok, msg = sess.set_static_ip(new_ip, mask, gateway, dns1, dns2)
                if ok:
                    ok_count += 1
                    self._log(f"  ✅ {dev['ip']} → {new_ip}", "ok")
                    self.after(0, lambda d=dev, ip=new_ip: self.tree.set(d["ip"], "statut", f"✅ {ip}"))
                else:
                    self._log(f"  ❌ {dev['ip']} : {msg}", "err")
                    self.after(0, lambda d=dev: self.tree.set(d["ip"], "statut", "❌ Échec"))
                time.sleep(1)

            self._log(f"Terminé : {ok_count}/{total} configurée(s). Patientez 30s pour que les copieurs redémarrent leur interface réseau.", 
                      "ok" if ok_count == total else "warn")
            self.after(0, lambda: messagebox.showinfo("Résultat",
                f"La configuration automatique a {ok_count}/{total} machine(s) configurée(s).\n"
                f"Patientez 30s pour que les copieurs redémarrent leur interface réseau."))
            self.after(0, lambda: self.btn_apply_all.config(
                state="normal", text="⚡  CONFIGURER TOUTES LES MACHINES"))
            self.after(0, lambda: self.btn_apply.config(state="normal"))

        threading.Thread(target=worker_all, daemon=True).start()


if __name__ == "__main__":
    app = RicohApp()
    app.mainloop()
