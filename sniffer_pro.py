import tkinter as tk
from tkinter import ttk, messagebox, filedialog, scrolledtext, simpledialog
import threading
import queue
from datetime import datetime
from collections import Counter
from scapy.all import sniff, IP, TCP, UDP, Raw, DNS, DNSQR, DNSRR, Ether, ARP, BOOTP, DHCP, ICMP
import re
import os
import ctypes
import sys
import socket
import ipaddress
import json
import csv
import tempfile
from urllib.parse import unquote
import shutil

# ============================================================
# VERSION INFO
# ============================================================
__version__ = "2.1.0"
__version_date__ = "2026-11-28"
__author__ = "Ricardo Rodriguez Fuentes"
__app_name__ = "Pro Network Sniffer"
__changelog__ = """
v2.1.0 (2026-11-28):
- Captura TODO el tráfico (sin filtro BPF restrictivo)
- Categorización completa: Imágenes, Textos, Archivos, DNS, ICMP, ARP, etc.
- Filtros por categoría en UI (checkboxes dinámicos)
- Detección WhatsApp/Telegram/Discord por dominio (aunque HTTPS cifrado)
- Botones IP→Nombre en toolbar y context menu restaurados
- UI más dinámica: paneles redimensionables, stats en tiempo real
- Mejor visualización origen→destino con nombres personalizados
- Versionado automático con backup

v2.0.0 (2026-11-27):
- Dark/Light mode toggle
- Filtro inteligente solo tráfico relevante
- Gestor nombres manual con CSV import/export
- Context menu: Ver Texto, Ver Imagen, Guardar Payload
- TCP Stream Reassembly para HTTP
- Detección Magic Bytes, MIME, FTP, SMB
"""

# ============================================================
# CONFIGURACIÓN Y CONSTANTES
# ============================================================

MAGIC_SIGNATURES = {
    b'\xFF\xD8\xFF': ('Imagen', 'JPEG', '.jpg'),
    b'\x89PNG\r\n\x1a\n': ('Imagen', 'PNG', '.png'),
    b'GIF87a': ('Imagen', 'GIF', '.gif'),
    b'GIF89a': ('Imagen', 'GIF', '.gif'),
    b'RIFF': ('Multimedia', 'RIFF (AVI/WAV/WebP)', '.riff'),
    b'\x00\x00\x00\x18ftypmp4': ('Video', 'MP4', '.mp4'),
    b'\x00\x00\x00\x1cftypisom': ('Video', 'MP4 ISO', '.mp4'),
    b'ftyp': ('Video/Audio', 'MP4/3GP/M4A', '.mp4'),
    b'ID3': ('Audio', 'MP3 ID3', '.mp3'),
    b'\xFF\xFB': ('Audio', 'MP3 Frame', '.mp3'),
    b'\xFF\xF3': ('Audio', 'MP3 Frame', '.mp3'),
    b'\xFF\xF2': ('Audio', 'MP3 Frame', '.mp3'),
    b'%PDF': ('Documento', 'PDF', '.pdf'),
    b'PK\x03\x04': ('Comprimido', 'ZIP/DOCX/XLSX/PPTX/APK/JAR', '.zip'),
    b'\x1F\x8B\x08': ('Comprimido', 'GZIP', '.gz'),
    b'BZh': ('Comprimido', 'BZIP2', '.bz2'),
    b'Rar!\x1A\x07\x00': ('Comprimido', 'RAR v4', '.rar'),
    b'Rar!\x1A\x07\x01\x00': ('Comprimido', 'RAR v5', '.rar'),
    b'7z\xBC\xAF\x27\x1C': ('Comprimido', '7-Zip', '.7z'),
    b'MZ': ('Ejecutable', 'PE (EXE/DLL/SYS)', '.exe'),
    b'\x7FELF': ('Ejecutable', 'ELF (Linux)', '.elf'),
    b'#!/': ('Script', 'Shebang', '.sh'),
    b'<html': ('Documento', 'HTML', '.html'),
    b'<!DOCTYPE html': ('Documento', 'HTML5', '.html'),
    b'<?xml': ('Documento', 'XML', '.xml'),
    b'{"': ('Datos', 'JSON', '.json'),
    b'[': ('Datos', 'JSON Array', '.json'),
}

ALL_CATEGORIES = [
    "Imagen", "Video", "Audio", "Documento", "Comprimido", "Ejecutable",
    "Script", "Datos", "Archivo/Recurso", "Transferencia FTP", "Multimedia",
    "Binario", "DNS", "ICMP", "ARP", "DHCP", "Mensajería", "Tráfico Web", "Tráfico Desconocido"
]

CAT_COLORS = {
    "Imagen": "#4ec9b0", "Video": "#569cd6", "Audio": "#c586c0",
    "Documento": "#ce9178", "Comprimido": "#dcdcaa", "Ejecutable": "#f44747",
    "Script": "#9cdcfe", "Datos": "#4ec9b0", "Archivo/Recurso": "#d16969",
    "Transferencia FTP": "#808080", "Multimedia": "#4ec9b0",
    "Binario": "#808080", "DNS": "#b5cea8", "ICMP": "#ff9966",
    "ARP": "#cccccc", "DHCP": "#aaccff", "Mensajería": "#dcdcaa",
    "Tráfico Web": "#80c0ff", "Tráfico Desconocido": "#888888"
}

MESSAGING_DOMAINS = {
    'whatsapp': 'WhatsApp', 'web.whatsapp': 'WhatsApp Web', 'api.whatsapp': 'WhatsApp API',
    'mmg.whatsapp': 'WhatsApp Media', 'telegram': 'Telegram', 'web.telegram': 'Telegram Web',
    'api.telegram': 'Telegram API', 'discord': 'Discord', 'discordapp': 'Discord',
    'discordmedia': 'Discord Media', 'messenger': 'Messenger', 'facebook': 'Facebook',
    'fbcdn': 'Facebook CDN', 'signal': 'Signal', 'signal.org': 'Signal',
    'teams': 'Teams', 'skype': 'Skype', 'slack': 'Slack',
}

EXT_CATEGORIES = {
    'Imagen': ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.tiff', '.ico', '.svg', '.heic'],
    'Video': ['.mp4', '.mkv', '.avi', '.mov', '.webm', '.flv', '.wmv', '.m4v', '.ts', '.m3u8'],
    'Audio': ['.mp3', '.wav', '.flac', '.aac', '.ogg', '.m4a', '.wma', '.opus'],
    'Documento': ['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.rtf', '.odt', '.csv'],
    'Comprimido': ['.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.tgz', '.xz'],
    'Ejecutable': ['.exe', '.dll', '.msi', '.apk', '.app', '.deb', '.rpm', '.bin', '.elf', '.so'],
    'Script': ['.js', '.py', '.php', '.sh', '.bat', '.ps1', '.vbs', '.pl', '.rb', '.lua'],
    'Datos': ['.json', '.xml', '.yaml', '.yml', '.ini', '.cfg', '.conf', '.sql', '.db'],
    'Fuente': ['.ttf', '.otf', '.woff', '.woff2', '.eot'],
}

MIME_CATEGORIES = {
    'image/': ('Imagen', 'Imagen'), 'video/': ('Video', 'Video'), 'audio/': ('Audio', 'Audio'),
    'application/pdf': ('Documento', 'PDF'), 'application/msword': ('Documento', 'DOC'),
    'application/vnd.openxmlformats': ('Documento', 'Office (OOXML)'),
    'application/zip': ('Comprimido', 'ZIP'), 'application/x-rar-compressed': ('Comprimido', 'RAR'),
    'application/x-7z-compressed': ('Comprimido', '7Z'), 'application/gzip': ('Comprimido', 'GZIP'),
    'application/x-msdownload': ('Ejecutable', 'EXE'), 'application/octet-stream': ('Binario', 'Desconocido'),
    'text/html': ('Documento', 'HTML'), 'text/plain': ('Documento', 'Texto'),
    'application/json': ('Datos', 'JSON'), 'application/xml': ('Datos', 'XML'),
    'text/javascript': ('Script', 'JS'), 'application/javascript': ('Script', 'JS'),
}

THEMES = {
    'dark': {
        'bg': '#1e1e1e', 'fg': '#d4d4d4', 'select_bg': '#264f78', 'select_fg': '#ffffff',
        'tree_bg': '#252526', 'tree_fg': '#d4d4d4', 'tree_alt': '#2d2d2d',
        'header_bg': '#333333', 'header_fg': '#ffffff',
        'frame_bg': '#1e1e1e', 'toolbar_bg': '#2d2d2d',
        'btn_bg': '#3c3c3c', 'btn_fg': '#d4d4d4', 'btn_active': '#4a4a4a',
        'accent': '#007acc', 'accent_fg': '#ffffff',
        'status_bg': '#007acc', 'status_fg': '#ffffff',
        'border': '#3c3c3c',
        'menu_bg': '#2d2d2d',
    },
    'light': {
        'bg': '#f3f3f3', 'fg': '#1e1e1e', 'select_bg': '#0078d7', 'select_fg': '#ffffff',
        'tree_bg': '#ffffff', 'tree_fg': '#1e1e1e', 'tree_alt': '#f7f7f7',
        'header_bg': '#e1e1e1', 'header_fg': '#1e1e1e',
        'frame_bg': '#f3f3f3', 'toolbar_bg': '#ffffff',
        'btn_bg': '#e1e1e1', 'btn_fg': '#1e1e1e', 'btn_active': '#d0d0d0',
        'accent': '#0078d7', 'accent_fg': '#ffffff',
        'status_bg': '#0078d7', 'status_fg': '#ffffff',
        'border': '#c8c8c8',
        'menu_bg': '#ffffff',
    }
}


# ============================================================
# VERSION MANAGER / BACKUP
# ============================================================

class VersionManager:
    def __init__(self, base_path):
        self.base_path = base_path
        self.versions_dir = os.path.join(os.path.dirname(base_path), "sniffer_versions")
        os.makedirs(self.versions_dir, exist_ok=True)

    def save_version(self, version, description):
        """Guarda copia de la versión actual"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        fname = f"sniffer_{version}_{timestamp}.py"
        fpath = os.path.join(self.versions_dir, fname)
        try:
            shutil.copy2(self.base_path, fpath)
            # Guardar metadatos
            meta = {
                "version": version,
                "date": timestamp,
                "description": description,
                "file": fname
            }
            meta_path = os.path.join(self.versions_dir, "versions.json")
            metas = []
            if os.path.exists(meta_path):
                with open(meta_path, 'r') as f:
                    metas = json.load(f)
            metas.append(meta)
            with open(meta_path, 'w') as f:
                json.dump(metas, f, indent=2)
            return fpath
        except Exception as e:
            return None

    def list_versions(self):
        meta_path = os.path.join(self.versions_dir, "versions.json")
        if os.path.exists(meta_path):
            with open(meta_path, 'r') as f:
                return json.load(f)
        return []


# ============================================================
# GESTOR DE NOMBRES PERSONALIZADOS (MANUAL)
# ============================================================

class CustomNameManager:
    def __init__(self):
        self.names = {}
        self.lock = threading.Lock()
        self.cache_file = os.path.join(os.path.expanduser("~"), ".sniffer_custom_names.json")
        self.load()

    def load(self):
        try:
            if os.path.exists(self.cache_file):
                with open(self.cache_file, 'r', encoding='utf-8') as f:
                    self.names = json.load(f)
        except: pass

    def save(self):
        try:
            with open(self.cache_file, 'w', encoding='utf-8') as f:
                json.dump(self.names, f, indent=2)
        except: pass

    def get_name(self, ip):
        with self.lock:
            return self.names.get(ip, ip)

    def set_name(self, ip, name):
        with self.lock:
            if name and name != ip:
                self.names[ip] = name
            elif ip in self.names:
                del self.names[ip]
            self.save()

    def get_all(self):
        with self.lock:
            return dict(self.names)

    def clear(self):
        with self.lock:
            self.names.clear()
            self.save()


# ============================================================
# REENSAMBLAJE TCP BÁSICO (HTTP Streams)
# ============================================================

class TCPStreamReassembler:
    def __init__(self):
        self.streams = {}
        self.lock = threading.Lock()
        self.max_streams = 1000

    def add_packet(self, packet):
        if not packet.haslayer(TCP) or not packet.haslayer(Raw):
            return None

        ip_layer = packet[IP]
        tcp_layer = packet[TCP]
        payload = bytes(tcp_layer.payload)

        if not payload:
            return None

        key = self._flow_key(ip_layer.src, tcp_layer.sport, ip_layer.dst, tcp_layer.dport)

        with self.lock:
            if key not in self.streams:
                if len(self.streams) >= self.max_streams:
                    oldest = next(iter(self.streams))
                    del self.streams[oldest]
                self.streams[key] = {'data': bytearray(), 'last_seq': tcp_layer.seq, 'syn_seen': False}

            stream = self.streams[key]

            if tcp_layer.flags & 0x02:  # SYN
                stream['syn_seen'] = True
                stream['last_seq'] = tcp_layer.seq + 1
                return None

            expected_seq = stream['last_seq']
            if tcp_layer.seq == expected_seq:
                stream['data'].extend(payload)
                stream['last_seq'] = tcp_layer.seq + len(payload)
            elif tcp_layer.seq > expected_seq:
                stream['data'].extend(b'\x00' * (tcp_layer.seq - expected_seq))
                stream['data'].extend(payload)
                stream['last_seq'] = tcp_layer.seq + len(payload)

            if tcp_layer.flags & 0x01:  # FIN
                complete_data = bytes(stream['data'])
                del self.streams[key]
                return complete_data

            return bytes(stream['data'])

    def _flow_key(self, ip1, port1, ip2, port2):
        if (ip1, port1) < (ip2, port2):
            return (ip1, port1, ip2, port2)
        else:
            return (ip2, port2, ip1, port1)


# ============================================================
# ANÁLISIS DE PAYLOAD COMPLETO
# ============================================================

def analyze_payload_full(payload_bytes, sport, dport, reassembled=False):
    if not payload_bytes or len(payload_bytes) < 4:
        return None, None, None, None, None, None, None, None

    # 1. HTTP
    http_ports = (80, 8080, 8000, 8888, 8081, 8082, 3000, 5000, 8008, 443)
    is_http_port = sport in http_ports or dport in http_ports

    if is_http_port:
        try:
            text_head = payload_bytes[:4096].decode('utf-8', errors='ignore')
            is_response = text_head.startswith('HTTP/')

            headers_end = text_head.find('\r\n\r\n')
            headers_text = text_head[:headers_end] if headers_end != -1 else text_head
            body = payload_bytes[headers_end+4:] if headers_end != -1 else b''

            content_type = None
            filename = None
            uri = None
            host = None
            method = None

            for line in headers_text.split('\r\n'):
                if line.lower().startswith('content-type:'):
                    content_type = line.split(':', 1)[1].strip().split(';')[0]
                elif line.lower().startswith('content-disposition:'):
                    match = re.search(r'filename=["\']?([^"\'\r\n;]+)', line, re.IGNORECASE)
                    if match: filename = unquote(match.group(1).strip())
                elif not is_response:
                    match = re.search(r'(GET|POST|PUT|HEAD|DELETE|PATCH)\s+(\S+)', line)
                    if match:
                        method = match.group(1)
                        uri = unquote(match.group(2))
                    match = re.search(r'Host:\s*(\S+)', line, re.IGNORECASE)
                    if match: host = match.group(1).lower()

            cat, subcat = None, None
            detected_app = None

            # Detectar apps de mensajería por Host/URI
            if host:
                for domain, app_name in MESSAGING_DOMAINS.items():
                    if domain in host:
                        detected_app = app_name
                        break

            if content_type:
                cat, subcat = MIME_CATEGORIES.get(content_type.lower(), (None, None))
                if not cat:
                    for k, v in MIME_CATEGORIES.items():
                        if content_type.lower().startswith(k): cat, subcat = v; break

            if not cat and filename:
                cat = get_category_from_ext(filename)
                subcat = filename

            if not cat and uri:
                cat = get_category_from_ext(uri)
                subcat = uri

            if not cat and body:
                cat, subcat, ext = get_category_from_magic_detailed(body)
                if cat:
                    return cat, subcat, f"HTTP Body (Magic)", filename, ext, content_type, body, detected_app

            detail = f"HTTP {'Resp' if is_response else 'Req'}"
            if method: detail += f" {method}"
            if content_type: detail += f" {content_type}"
            if uri: detail += f" {uri[:80]}"
            if host: detail += f" [Host: {host}]"
            return cat, subcat, detail, filename, None, content_type, body if body else payload_bytes, detected_app
        except Exception:
            pass

    # 2. FTP
    if sport in (20, 21) or dport in (20, 21):
        try:
            text = payload_bytes.decode('utf-8', errors='ignore')
            match = re.search(r'(RETR|STOR|LIST|DELE|RNFR|RNTO)\s+(\S+)', text)
            if match:
                fname = match.group(2)
                cat = get_category_from_ext(fname)
                return cat or 'Transferencia FTP', fname, f"FTP {match.group(1)}", fname, os.path.splitext(fname)[1], 'ftp', payload_bytes, None
        except: pass

    # 3. SMB
    if sport in (445, 139) or dport in (445, 139):
        if payload_bytes.startswith(b'\xfeSMB') or payload_bytes.startswith(b'\xffSMB'):
            return 'Archivo/Recurso', 'SMB', 'Tráfico SMB', None, None, 'smb', payload_bytes, None

    # 4. DNS
    if sport == 53 or dport == 53:
        try:
            # Scapy DNS parsing handled separately, but check for plaintext
            pass
        except: pass

    # 5. Magic Bytes
    cat, subcat, ext = get_category_from_magic_detailed(payload_bytes)
    if cat:
        return cat, subcat, f"Magic Bytes {sport}->{dport}", None, ext, None, payload_bytes, None

    # 6. Texto plano detectable
    if is_http_port or sport in (443, 80) or dport in (443, 80):
        try:
            text = payload_bytes[:2048].decode('utf-8', errors='ignore')
            if text.strip().startswith(('{', '[', '<', '<?xml', '<html', '<!DOCTYPE')):
                return 'Datos', 'Texto Estructurado', f'Texto plano {sport}->{dport}', None, '.txt', 'text/plain', payload_bytes, None
        except: pass

    # 7. Por puerto conocido
    well_known = {
        22: ('Tráfico', 'SSH'), 23: ('Tráfico', 'Telnet'), 25: ('Tráfico', 'SMTP'),
        110: ('Tráfico', 'POP3'), 143: ('Tráfico', 'IMAP'), 993: ('Tráfico', 'IMAPS'),
        995: ('Tráfico', 'POP3S'), 3306: ('Tráfico', 'MySQL'), 5432: ('Tráfico', 'PostgreSQL'),
        6379: ('Tráfico', 'Redis'), 27017: ('Tráfico', 'MongoDB'),
    }
    for p, (c, s) in well_known.items():
        if sport == p or dport == p:
            return c, s, f"Puerto {p}", None, None, None, payload_bytes, None

    return None, None, None, None, None, None, payload_bytes, None


def get_category_from_ext(filename):
    ext = os.path.splitext(filename.lower())[1]
    for cat, exts in EXT_CATEGORIES.items():
        if ext in exts: return cat
    return None


def get_category_from_magic_detailed(payload_bytes):
    for sig, (cat, subcat, ext) in MAGIC_SIGNATURES.items():
        if payload_bytes.startswith(sig):
            return cat, subcat, ext
    return None, None, None


# ============================================================
# VENTANA GESTIÓN DE NOMBRES PERSONALIZADOS
# ============================================================

class NameManagerWindow:
    def __init__(self, parent, name_manager, on_update_callback, theme):
        self.name_manager = name_manager
        self.on_update = on_update_callback
        self.theme = theme
        self.win = tk.Toplevel(parent)
        self.win.title("🖥️ Gestor de Nombres de Dispositivos")
        self.win.geometry("550x450")
        self.win.transient(parent)
        self.apply_theme()

        tb = ttk.Frame(self.win, padding=5)
        tb.pack(fill=tk.X)
        ttk.Button(tb, text="➕ Agregar IP", command=self.add_ip).pack(side=tk.LEFT, padx=2)
        ttk.Button(tb, text="✏️ Editar", command=self.edit_name).pack(side=tk.LEFT, padx=2)
        ttk.Button(tb, text="🗑 Eliminar", command=self.delete_name).pack(side=tk.LEFT, padx=2)
        ttk.Separator(tb, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)
        ttk.Button(tb, text="📥 Importar CSV", command=self.import_csv).pack(side=tk.LEFT, padx=2)
        ttk.Button(tb, text="💾 Exportar CSV", command=self.export_csv).pack(side=tk.LEFT, padx=2)
        ttk.Separator(tb, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)
        ttk.Button(tb, text="🔄 Actualizar Tabla Principal", command=lambda: self.on_update() if self.on_update else None).pack(side=tk.LEFT, padx=2)

        self.tree = ttk.Treeview(self.win, columns=("IP", "Nombre"), show="headings")
        self.tree.heading("IP", text="IP")
        self.tree.heading("Nombre", text="Nombre Personalizado")
        self.tree.column("IP", width=180)
        self.tree.column("Nombre", width=340)
        self.tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        self.tree.bind("<Double-1>", lambda e: self.edit_name())
        self.refresh()

    def apply_theme(self):
        t = self.theme
        self.win.configure(bg=t['bg'])
        style = ttk.Style()
        style.configure("NM.Treeview", background=t['tree_bg'], foreground=t['tree_fg'],
                       fieldbackground=t['tree_bg'])
        style.configure("NM.Treeview.Heading", background=t['header_bg'], foreground=t['header_fg'])
        self.tree.configure(style="NM.Treeview")

    def refresh(self):
        self.tree.delete(*self.tree.get_children())
        for ip, name in sorted(self.name_manager.get_all().items()):
            self.tree.insert("", tk.END, values=(ip, name))

    def add_ip(self):
        ip = simpledialog.askstring("Agregar IP", "Dirección IP:", parent=self.win)
        if not ip: return
        try: ipaddress.ip_address(ip)
        except: messagebox.showerror("Error", "IP inválida"); return
        name = simpledialog.askstring("Nombre", f"Nombre para {ip}:", parent=self.win)
        if name:
            self.name_manager.set_name(ip, name)
            self.refresh()
            if self.on_update: self.on_update()

    def edit_name(self):
        sel = self.tree.selection()
        if not sel: return
        ip, current = self.tree.item(sel[0])['values']
        name = simpledialog.askstring("Editar Nombre", f"Nuevo nombre para {ip}:", initialvalue=current, parent=self.win)
        if name is not None:
            self.name_manager.set_name(ip, name)
            self.refresh()
            if self.on_update: self.on_update()

    def delete_name(self):
        sel = self.tree.selection()
        if not sel: return
        ip = self.tree.item(sel[0])['values'][0]
        if messagebox.askyesno("Confirmar", f"Eliminar nombre para {ip}?"):
            self.name_manager.set_name(ip, "")
            self.refresh()
            if self.on_update: self.on_update()

    def import_csv(self):
        filepath = filedialog.askopenfilename(filetypes=[("CSV", "*.csv")], title="Importar nombres (columnas: IP,Nombre)")
        if not filepath: return
        try:
            with open(filepath, 'r', encoding='utf-8-sig') as f:
                reader = csv.DictReader(f)
                ip_col = next((c for c in reader.fieldnames if 'ip' in c.lower()), None)
                name_col = next((c for c in reader.fieldnames if 'name' in c.lower() or 'host' in c.lower()), None)
                if not ip_col or not name_col:
                    messagebox.showerror("Error", "CSV debe tener columnas 'IP' y 'Nombre'")
                    return
                count = 0
                for row in reader:
                    ip = row[ip_col].strip()
                    name = row[name_col].strip()
                    if ip and name:
                        try: ipaddress.ip_address(ip)
                        except: continue
                        self.name_manager.set_name(ip, name)
                        count += 1
                self.refresh()
                if self.on_update: self.on_update()
                messagebox.showinfo("OK", f"Importados {count} nombres")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def export_csv(self):
        filepath = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")])
        if not filepath: return
        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow(["IP", "Nombre"])
                for ip, name in sorted(self.name_manager.get_all().items()):
                    writer.writerow([ip, name])
            messagebox.showinfo("OK", "Exportado correctamente")
        except Exception as e:
            messagebox.showerror("Error", str(e))


# ============================================================
# PANEL DE FILTROS POR CATEGORÍA (DINÁMICO)
# ============================================================

class CategoryFilterPanel:
    def __init__(self, parent, app, theme):
        self.app = app
        self.theme = theme
        self.frame = ttk.LabelFrame(parent, text=" 🎯 Filtros por Categoría ", padding=5)
        self.vars = {}
        self._build()

    def _build(self):
        # Scrollable frame
        canvas = tk.Canvas(self.frame, height=200, bg=self.theme['frame_bg'], highlightthickness=0)
        scrollbar = ttk.Scrollbar(self.frame, orient="vertical", command=canvas.yview)
        self.inner = ttk.Frame(canvas)
        self.inner.bind("<Configure>", lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.create_window((0, 0), window=self.inner, anchor="nw")
        canvas.configure(yscrollcommand=scrollbar.set)
        canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Select All / None - use grid for consistency
        btn_frame = ttk.Frame(self.inner)
        btn_frame.grid(row=0, column=0, columnspan=4, sticky=tk.EW, pady=2)
        ttk.Button(btn_frame, text="☑️ Todas", command=self.select_all).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="☐ Ninguna", command=self.select_none).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="🔍 Solo Archivos", command=self.select_files_only).pack(side=tk.LEFT, padx=2)
        ttk.Button(btn_frame, text="💬 Solo Mensajería", command=self.select_messaging_only).pack(side=tk.LEFT, padx=2)

        # Checkboxes por categoría
        for i, cat in enumerate(ALL_CATEGORIES):
            var = tk.BooleanVar(value=True)
            self.vars[cat] = var
            color = CAT_COLORS.get(cat, "#888888")
            row = (i // 2) + 1  # +1 to leave row 0 for buttons
            col = (i % 2) * 2
            cb = ttk.Checkbutton(self.inner, text=f"  {cat}  ", variable=var,
                                command=self.on_change)
            cb.grid(row=row, column=col, sticky=tk.W, padx=10, pady=1)
            # Pequeño indicador de color
            color_label = tk.Label(self.inner, text="■", fg=color, bg=self.theme['frame_bg'], font=("Segoe UI", 10))
            color_label.grid(row=row, column=col+1, sticky=tk.W)

        self.inner.grid_columnconfigure(0, weight=1)
        self.inner.grid_columnconfigure(2, weight=1)

    def select_all(self):
        for v in self.vars.values(): v.set(True)
        self.on_change()

    def select_none(self):
        for v in self.vars.values(): v.set(False)
        self.on_change()

    def select_files_only(self):
        file_cats = {"Imagen", "Video", "Audio", "Documento", "Comprimido", "Ejecutable", "Script", "Datos", "Archivo/Recurso", "Transferencia FTP", "Multimedia"}
        for cat, v in self.vars.items(): v.set(cat in file_cats)
        self.on_change()

    def select_messaging_only(self):
        for cat, v in self.vars.items(): v.set(cat == "Mensajería")
        self.on_change()

    def on_change(self):
        self.app.update_category_filters({cat: var.get() for cat, var in self.vars.items()})

    def is_enabled(self, category):
        return self.vars.get(category, tk.BooleanVar(value=True)).get()


# ============================================================
# INTERFAZ GRÁFICA PRINCIPAL
# ============================================================

class ProSnifferApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"🔬 Pro Network Sniffer v{__version__} - Dark Mode Edition")
        self.root.geometry("1600x950")
        self.root.minsize(1200, 750)

        # Estado
        self.is_sniffing = False
        self.packet_queue = queue.Queue()
        self.stats_counter = Counter()
        self.total_packets = 0
        self.displayed_packets = 0
        self.max_rows = 10000
        self.current_theme = 'dark'

        # Configuración de filtrado
        self.filter_category_enabled = {cat: True for cat in ALL_CATEGORIES}
        self.filter_src_ip = None
        self.filter_dst_ip = None
        self.filter_port = None
        self.capture_all_traffic = True  # NUEVO: captura todo, filtra en UI

        # Módulos
        self.name_manager = CustomNameManager()
        self.reassembler = TCPStreamReassembler()
        self.packet_store = {}
        self.version_mgr = VersionManager(__file__)

        self._apply_theme()
        self._build_ui()
        self._start_queue_processor()
        self._auto_save_version("initial")

    def _auto_save_version(self, desc):
        """Auto-guardar versión cada cierto tiempo"""
        self.version_mgr.save_version(__version__, desc)

    def _apply_theme(self):
        t = THEMES[self.current_theme]
        self.root.configure(bg=t['bg'])

        style = ttk.Style()
        style.theme_use('clam')

        style.configure(".", background=t['bg'], foreground=t['fg'], font=("Segoe UI", 9))
        style.configure("TFrame", background=t['frame_bg'])
        style.configure("TLabel", background=t['frame_bg'], foreground=t['fg'])
        style.configure("TLabelFrame", background=t['frame_bg'], foreground=t['fg'])
        style.configure("TLabelFrame.Label", background=t['frame_bg'], foreground=t['fg'], font=("Segoe UI", 9, "bold"))
        style.configure("TButton", background=t['btn_bg'], foreground=t['btn_fg'], borderwidth=1, focusthickness=0, focuscolor='none')
        style.map("TButton", background=[('active', t['btn_active']), ('pressed', t['accent'])])
        style.configure("Accent.TButton", background=t['accent'], foreground=t['accent_fg'], font=("Segoe UI", 9, "bold"))
        style.map("Accent.TButton", background=[('active', t['accent']), ('pressed', '#005a9e')])
        style.configure("TEntry", fieldbackground=t['tree_bg'], foreground=t['tree_fg'], borderwidth=1, insertcolor=t['fg'])
        style.configure("TNotebook", background=t['frame_bg'], borderwidth=0)
        style.configure("TNotebook.Tab", background=t['btn_bg'], foreground=t['btn_fg'], padding=[12, 6], font=("Segoe UI", 9))
        style.map("TNotebook.Tab", background=[('selected', t['accent'])], foreground=[('selected', t['accent_fg'])])

        style.configure("Treeview", background=t['tree_bg'], foreground=t['tree_fg'], fieldbackground=t['tree_bg'], borderwidth=0, rowheight=24, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", background=t['header_bg'], foreground=t['header_fg'], font=("Segoe UI", 9, "bold"), relief="flat", borderwidth=1)
        style.map("Treeview", background=[('selected', t['select_bg'])], foreground=[('selected', t['select_fg'])])

        style.configure("Vertical.TScrollbar", background=t['btn_bg'], troughcolor=t['frame_bg'], borderwidth=0, arrowcolor=t['fg'])
        style.configure("Horizontal.TScrollbar", background=t['btn_bg'], troughcolor=t['frame_bg'], borderwidth=0, arrowcolor=t['fg'])
        style.configure("TPanedwindow", background=t['frame_bg'])

        for cat, color in CAT_COLORS.items():
            style.configure(f"{cat}.Treeview", foreground=color)

    def _build_ui(self):
        # --- Toolbar Superior ---
        toolbar = ttk.Frame(self.root, padding=8)
        toolbar.pack(fill=tk.X)
        t = THEMES[self.current_theme]
        toolbar.configure(style="Toolbar.TFrame")

        # Grupo Captura
        g_cap = ttk.LabelFrame(toolbar, text=" 🎬 Captura ", padding=8)
        g_cap.pack(side=tk.LEFT, padx=5, fill=tk.Y)

        self.btn_start = ttk.Button(g_cap, text="▶ Iniciar Captura", command=self.start_capture, style="Accent.TButton")
        self.btn_start.pack(side=tk.LEFT, padx=3)
        self.btn_stop = ttk.Button(g_cap, text="⏹ Detener", command=self.stop_capture, state=tk.DISABLED)
        self.btn_stop.pack(side=tk.LEFT, padx=3)

        # Modo captura
        self.var_capture_all = tk.BooleanVar(value=True)
        ttk.Checkbutton(g_cap, text="📡 Capturar TODO", variable=self.var_capture_all, command=self.toggle_capture_mode).pack(side=tk.LEFT, padx=10)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # Grupo Nombres - BOTONES RESTAURADOS
        g_names = ttk.LabelFrame(toolbar, text=" 🖥️ Dispositivos (IP → Nombre) ", padding=8)
        g_names.pack(side=tk.LEFT, padx=5, fill=tk.Y)
        ttk.Button(g_names, text="➕ Nombrar IP Origen", command=lambda: self.quick_name_ip('src')).pack(side=tk.LEFT, padx=2)
        ttk.Button(g_names, text="➕ Nombrar IP Destino", command=lambda: self.quick_name_ip('dst')).pack(side=tk.LEFT, padx=2)
        ttk.Button(g_names, text="📋 Gestor Completo", command=self.open_name_manager).pack(side=tk.LEFT, padx=2)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # Grupo Acciones
        g_act = ttk.LabelFrame(toolbar, text=" ⚡ Acciones ", padding=8)
        g_act.pack(side=tk.LEFT, padx=5, fill=tk.Y)
        ttk.Button(g_act, text="🗑 Limpiar Tabla", command=self.clear_table).pack(side=tk.LEFT, padx=2)
        ttk.Button(g_act, text="💾 Exportar CSV", command=self.export_csv).pack(side=tk.LEFT, padx=2)
        ttk.Button(g_act, text="📦 Versionar Código", command=self.save_version_dialog).pack(side=tk.LEFT, padx=2)
        ttk.Button(g_act, text="ℹ️ Acerca de", command=self.show_about).pack(side=tk.LEFT, padx=2)

        ttk.Separator(toolbar, orient=tk.VERTICAL).pack(side=tk.LEFT, fill=tk.Y, padx=5)

        # Tema
        g_theme = ttk.LabelFrame(toolbar, text=" 🎨 Tema ", padding=8)
        g_theme.pack(side=tk.LEFT, padx=5, fill=tk.Y)
        self.btn_theme = ttk.Button(g_theme, text="☀️ Modo Claro", command=self.toggle_theme)
        self.btn_theme.pack(side=tk.LEFT, padx=2)

        # Status Bar Derecha
        self.lbl_status = ttk.Label(toolbar, text="Estado: Listo | Paquetes: 0 | Mostrados: 0",
                                   font=("Segoe UI", 9), background=t['status_bg'], foreground=t['status_fg'],
                                   padding=(10, 5))
        self.lbl_status.pack(side=tk.RIGHT, padx=10)

        # --- Panel Principal ---
        paned = ttk.PanedWindow(self.root, orient=tk.HORIZONTAL)
        paned.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # --- Izquierda: Tabla Principal + Filtros Categoría ---
        left_paned = ttk.PanedWindow(paned, orient=tk.VERTICAL)
        paned.add(left_paned, weight=4)

        # Tabla
        table_frame = ttk.Frame(left_paned)
        left_paned.add(table_frame, weight=4)

        columns = ("#", "Hora", "Categoría", "Tipo/Subtipo", "Protocolo", "Origen → Destino", "Dispositivo Origen", "Dispositivo Destino", "Detalle / Archivo", "Tamaño", "App")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", selectmode="browse")

        for col in columns:
            self.tree.heading(col, text=col)

        self.tree.column("#", width=50, anchor=tk.CENTER, stretch=False)
        self.tree.column("Hora", width=85, anchor=tk.CENTER, stretch=False)
        self.tree.column("Categoría", width=110, anchor=tk.CENTER, stretch=False)
        self.tree.column("Tipo/Subtipo", width=150, anchor=tk.CENTER, stretch=False)
        self.tree.column("Protocolo", width=55, anchor=tk.CENTER, stretch=False)
        self.tree.column("Origen → Destino", width=320, anchor=tk.CENTER)
        self.tree.column("Dispositivo Origen", width=180, anchor=tk.W)
        self.tree.column("Dispositivo Destino", width=180, anchor=tk.W)
        self.tree.column("Detalle / Archivo", width=480, anchor=tk.W)
        self.tree.column("Tamaño", width=70, anchor=tk.E, stretch=False)
        self.tree.column("App", width=120, anchor=tk.CENTER, stretch=False)

        vsb = ttk.Scrollbar(table_frame, orient="vertical", command=self.tree.yview)
        hsb = ttk.Scrollbar(table_frame, orient="horizontal", command=self.tree.xview)
        self.tree.configure(yscrollcommand=vsb.set, xscrollcommand=hsb.set)

        self.tree.grid(row=0, column=0, sticky="nsew")
        vsb.grid(row=0, column=1, sticky="ns")
        hsb.grid(row=1, column=0, sticky="ew")
        table_frame.grid_rowconfigure(0, weight=1)
        table_frame.grid_columnconfigure(0, weight=1)

        # Bindings
        self.tree.bind("<Double-1>", self.show_packet_detail_window)
        self.tree.bind("<Button-3>", self.show_context_menu)

        # Context Menu MEJORADO
        self.context_menu = tk.Menu(self.root, tearoff=0)
        t = THEMES[self.current_theme]
        self.context_menu.configure(bg=t['menu_bg'], fg=t['fg'], activebackground=t['accent'],
                                   activeforeground=t['accent_fg'], borderwidth=0, font=("Segoe UI", 9))
        self.context_menu.add_command(label="📝 Ver Texto / HTML Completo", command=self.view_text_content)
        self.context_menu.add_command(label="🖼️ Ver / Guardar Imagen", command=self.view_image_content)
        self.context_menu.add_command(label="💾 Guardar Payload Crudo (.bin)", command=self.save_raw_payload)
        self.context_menu.add_separator()
        self.context_menu.add_command(label="📋 Copiar IP Origen", command=lambda: self.copy_ip('src'))
        self.context_menu.add_command(label="📋 Copiar IP Destino", command=lambda: self.copy_ip('dst'))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="✏️ Poner Nombre a IP Origen", command=lambda: self.set_custom_name('src'))
        self.context_menu.add_command(label="✏️ Poner Nombre a IP Destino", command=lambda: self.set_custom_name('dst'))
        self.context_menu.add_separator()
        self.context_menu.add_command(label="🔍 Filtrar solo esta IP Origen", command=lambda: self.filter_by_ip('src'))
        self.context_menu.add_command(label="🔍 Filtrar solo esta IP Destino", command=lambda: self.filter_by_ip('dst'))
        self.context_menu.add_command(label="🔄 Quitar filtros IP", command=self.clear_ip_filters)

        # Tag para filas alternadas
        self.tree.tag_configure('odd', background=THEMES[self.current_theme]['tree_alt'])

        # Panel de Filtros por Categoría (abajo)
        filter_frame = ttk.Frame(left_paned)
        left_paned.add(filter_frame, weight=1)
        self.cat_filter_panel = CategoryFilterPanel(filter_frame, self, t)

        # --- Derecha: Estadísticas ---
        right_frame = ttk.Frame(paned, width=380)
        paned.add(right_frame, weight=1)

        nb = ttk.Notebook(right_frame)
        nb.pack(fill=tk.BOTH, expand=True)

        # Stats Categorías
        stats_frame = ttk.Frame(nb)
        nb.add(stats_frame, text="📊 Categorías")
        self.stats_tree = ttk.Treeview(stats_frame, columns=("Cat", "Count"), show="headings")
        self.stats_tree.heading("Cat", text="Categoría")
        self.stats_tree.heading("Count", text="Conteo")
        self.stats_tree.column("Cat", width=240); self.stats_tree.column("Count", width=80, anchor=tk.CENTER)
        self.stats_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Top Talkers
        talkers_frame = ttk.Frame(nb)
        nb.add(talkers_frame, text="🗣 Top IPs")
        self.talkers_tree = ttk.Treeview(talkers_frame, columns=("IP", "Nombre", "Count"), show="headings")
        self.talkers_tree.heading("IP", text="IP"); self.talkers_tree.heading("Nombre", text="Nombre"); self.talkers_tree.heading("Count", text="Pkts")
        self.talkers_tree.column("IP", width=120); self.talkers_tree.column("Nombre", width=160); self.talkers_tree.column("Count", width=60, anchor=tk.CENTER)
        self.talkers_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # DNS
        dns_frame = ttk.Frame(nb)
        nb.add(dns_frame, text="🌐 DNS")
        self.dns_tree = ttk.Treeview(dns_frame, columns=("Domain", "Type", "Count"), show="headings")
        self.dns_tree.heading("Domain", text="Dominio"); self.dns_tree.heading("Type", text="Tipo"); self.dns_tree.heading("Count", text="Consultas")
        self.dns_tree.column("Domain", width=200); self.dns_tree.column("Type", width=50, anchor=tk.CENTER); self.dns_tree.column("Count", width=60, anchor=tk.CENTER)
        self.dns_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Apps detectadas
        apps_frame = ttk.Frame(nb)
        nb.add(apps_frame, text="💬 Apps")
        self.apps_tree = ttk.Treeview(apps_frame, columns=("App", "Count"), show="headings")
        self.apps_tree.heading("App", text="Aplicación"); self.apps_tree.heading("Count", text="Conexiones")
        self.apps_tree.column("App", width=220); self.apps_tree.column("Count", width=80, anchor=tk.CENTER)
        self.apps_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Puertos
        ports_frame = ttk.Frame(nb)
        nb.add(ports_frame, text="🔌 Puertos")
        self.ports_tree = ttk.Treeview(ports_frame, columns=("Port", "Proto", "Count"), show="headings")
        self.ports_tree.heading("Port", text="Puerto"); self.ports_tree.heading("Proto", text="Proto"); self.ports_tree.heading("Count", text="Pkts")
        self.ports_tree.column("Port", width=70, anchor=tk.CENTER); self.ports_tree.column("Proto", width=50, anchor=tk.CENTER); self.ports_tree.column("Count", width=60, anchor=tk.CENTER)
        self.ports_tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)

        # Barra estado inferior
        self.status_var = tk.StringVar(value=f"Listo v{__version__}. Ejecuta como Administrador. 📡 Captura TODO activado. Filtros por categoría activos. Clic derecho para acciones.")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, relief="flat", anchor=tk.W, padding=8,
                              background=t['status_bg'], foreground=t['status_fg'], font=("Segoe UI", 9))
        status_bar.pack(fill=tk.X, side=tk.BOTTOM)

    def toggle_theme(self):
        self.current_theme = 'light' if self.current_theme == 'dark' else 'dark'
        self._apply_theme()
        self.btn_theme.config(text="🌙 Modo Oscuro" if self.current_theme == 'light' else "☀️ Modo Claro")
        self.tree.tag_configure('odd', background=THEMES[self.current_theme]['tree_alt'])
        t = THEMES[self.current_theme]
        self.context_menu.configure(bg=t['menu_bg'], fg=t['fg'], activebackground=t['accent'], activeforeground=t['accent_fg'])
        self.lbl_status.configure(background=t['status_bg'], foreground=t['status_fg'])
        # Rebuild cat filter panel
        self.cat_filter_panel.frame.destroy()
        self.cat_filter_panel = CategoryFilterPanel(self.cat_filter_panel.frame.master, self, t)
        self.cat_filter_panel.frame.pack(fill=tk.BOTH, expand=True)
        self.refresh_tree_colors()

    def refresh_tree_colors(self):
        for idx, item_id in enumerate(self.tree.get_children()):
            tags = list(self.tree.item(item_id)['tags'])
            if idx % 2 == 1:
                if 'odd' not in tags: tags.append('odd')
            else:
                if 'odd' in tags: tags.remove('odd')
            self.tree.item(item_id, tags=tuple(tags))

    def toggle_capture_mode(self):
        self.capture_all_traffic = self.var_capture_all.get()
        mode = "TODO el tráfico" if self.capture_all_traffic else "Solo puertos conocidos"
        self.status_var.set(f"Modo captura: {mode}")

    def update_category_filters(self, filters):
        self.filter_category_enabled = filters
        enabled = sum(1 for v in filters.values() if v)
        self.status_var.set(f"Filtros categoría: {enabled}/{len(filters)} habilitados")

    def _start_queue_processor(self):
        self.root.after(30, self._process_queue)

    def _process_queue(self):
        try:
            processed = 0
            while not self.packet_queue.empty() and processed < 250:
                msg_type, data = self.packet_queue.get_nowait()
                if msg_type == "PACKET":
                    self._analyze_and_enqueue(data)
                elif msg_type == "ERROR_PERM":
                    messagebox.showerror("Error de Permisos", "No se pudo abrir la interfaz de red.\n\nEjecutar como Administrador.")
                    self.stop_capture()
                elif msg_type == "ERROR":
                    messagebox.showerror("Error de Captura", f"Error inesperado:\n{data}")
                    self.stop_capture()
                processed += 1
        except queue.Empty:
            pass
        finally:
            self.root.after(30, self._process_queue)

    # ========== LÓGICA DE CAPTURA ==========

    def start_capture(self):
        self.is_sniffing = True
        self.btn_start.config(state=tk.DISABLED)
        self.btn_stop.config(state=tk.NORMAL)
        self.status_var.set("🟢 Capturando TODO el tráfico... (Requiere Admin + Npcap)")
        self.lbl_status.config(text="Estado: 🟢 Capturando")
        self.sniff_thread = threading.Thread(target=self._sniff_loop, daemon=True)
        self.sniff_thread.start()

    def stop_capture(self):
        self.is_sniffing = False
        self.btn_start.config(state=tk.NORMAL)
        self.btn_stop.config(state=tk.DISABLED)
        self.status_var.set("🔴 Captura detenida.")
        self.lbl_status.config(text="Estado: 🔴 Detenido")

    def _sniff_loop(self):
        try:
            if self.capture_all_traffic:
                # Sin filtro BPF = captura TODO
                sniff(prn=self._packet_callback, stop_filter=lambda p: not self.is_sniffing, store=False)
            else:
                # Filtro BPF para puertos interesantes
                bpf_filter = "tcp or udp or icmp or arp"
                sniff(prn=self._packet_callback, stop_filter=lambda p: not self.is_sniffing, store=False, filter=bpf_filter)
        except PermissionError:
            self.packet_queue.put(("ERROR_PERM", None))
        except Exception as e:
            try:
                sniff(prn=self._packet_callback, stop_filter=lambda p: not self.is_sniffing, store=False)
            except PermissionError:
                self.packet_queue.put(("ERROR_PERM", None))
            except Exception as e2:
                self.packet_queue.put(("ERROR", str(e2)))

    def _packet_callback(self, packet):
        if not self.is_sniffing: return
        # NO pre-filtrado agresivo - capturar todo para análisis completo
        self.packet_queue.put(("PACKET", packet))

    def _analyze_and_enqueue(self, packet):
        self.total_packets += 1

        ip_src = ip_dst = "N/A"
        sport = dport = 0
        proto_name = "OTRO"
        payload = b""
        length = len(packet)

        if packet.haslayer(Ether):
            pass

        if packet.haslayer(IP):
            ip_src = packet[IP].src
            ip_dst = packet[IP].dst

            if packet.haslayer(TCP):
                proto_name = "TCP"
                sport = packet[TCP].sport
                dport = packet[TCP].dport
                if packet.haslayer(Raw): payload = bytes(packet[Raw].load)
            elif packet.haslayer(UDP):
                proto_name = "UDP"
                sport = packet[UDP].sport
                dport = packet[UDP].dport
                if packet.haslayer(Raw): payload = bytes(packet[Raw].load)
                if sport == 53 or dport == 53: self._parse_dns(packet)
            elif packet.haslayer(ICMP):
                proto_name = "ICMP"
            else:
                proto_name = f"IP/{packet[IP].proto}"

        elif packet.haslayer(ARP):
            proto_name = "ARP"
            ip_src = packet[ARP].psrc
            ip_dst = packet[ARP].pdst
        elif packet.haslayer(DHCP) or (packet.haslayer(UDP) and (packet[UDP].sport == 67 or packet[UDP].dport == 68)):
            proto_name = "DHCP"

        # Filtros IP/Puerto usuario
        if not self._passes_filters(ip_src, ip_dst, sport, dport):
            return

        # Reensamblaje TCP
        stream_data = None
        if proto_name == "TCP":
            stream_data = self.reassembler.add_packet(packet)
            analysis_payload = stream_data if stream_data and len(stream_data) > len(payload) else payload
        else:
            analysis_payload = payload

        # Análisis completo
        category, subcat, detail, filename, ext, mime, relevant_payload, detected_app = analyze_payload_full(analysis_payload, sport, dport, reassembled=bool(stream_data))

        # Categorizar protocolos base si no hay payload específico
        if not category:
            if proto_name == "DNS":
                category, subcat = "DNS", "Consulta/Respuesta"
            elif proto_name == "ICMP":
                category, subcat = "ICMP", "Ping/Error"
            elif proto_name == "ARP":
                category, subcat = "ARP", "Resolución MAC"
            elif proto_name == "DHCP":
                category, subcat = "DHCP", "Asignación IP"
            elif proto_name == "TCP":
                category, subcat = "Tráfico Web", f"TCP {sport}→{dport}"
            elif proto_name == "UDP":
                category, subcat = "Tráfico Desconocido", f"UDP {sport}→{dport}"
            else:
                category, subcat = "Tráfico Desconocido", proto_name

        # FILTRO POR CATEGORÍA (UI)
        if not self.filter_category_enabled.get(category, True):
            return

        # Stats
        if category: self.stats_counter[category] += 1
        if detected_app: self.stats_counter[f"App:{detected_app}"] += 1
        self.stats_counter["Total Paquetes"] += 1
        self.stats_counter[f"IP:{ip_src}"] += 1
        self.stats_counter[f"IP:{ip_dst}"] += 1
        self.stats_counter[f"Port:{sport}"] += 1
        self.stats_counter[f"Port:{dport}"] += 1

        # Nombres personalizados
        name_src = self.name_manager.get_name(ip_src)
        name_dst = self.name_manager.get_name(ip_dst)

        # Insertar en GUI
        if self.displayed_packets < self.max_rows:
            self.displayed_packets += 1
            ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
            direction = f"{ip_src}:{sport} → {ip_dst}:{dport}"
            file_info = detail or ""
            if filename: file_info += f" | 📄 {filename}"

            cat_display = category or "Desconocido"
            sub_display = subcat or (detected_app or "")

            item_id = self.root.after(0, self._insert_row, self.displayed_packets, ts, cat_display, sub_display,
                           proto_name, direction, name_src, name_dst, file_info, length, detected_app or "")

            if item_id:
                self.packet_store[item_id] = {
                    'packet': packet, 'payload': payload, 'stream_data': stream_data,
                    'relevant_payload': relevant_payload, 'analysis': (category, subcat, detail, filename, ext, mime),
                    'ip_src': ip_src, 'ip_dst': ip_dst, 'sport': sport, 'dport': dport,
                    'detected_app': detected_app, 'proto': proto_name
                }

    def _passes_filters(self, ip_src, ip_dst, sport, dport):
        if self.filter_src_ip:
            try:
                net = ipaddress.ip_network(self.filter_src_ip, strict=False)
                if ipaddress.ip_address(ip_src) not in net: return False
            except: pass
        if self.filter_dst_ip:
            try:
                net = ipaddress.ip_network(self.filter_dst_ip, strict=False)
                if ipaddress.ip_address(ip_dst) not in net: return False
            except: pass
        if self.filter_port:
            try:
                p = int(self.filter_port)
                if sport != p and dport != p: return False
            except: pass
        return True

    def _parse_dns(self, packet):
        if packet.haslayer(DNSQR):
            qname = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
            qtype = packet[DNSQR].qtype
            type_str = {1:"A", 28:"AAAA", 15:"MX", 16:"TXT", 5:"CNAME", 12:"PTR", 33:"SRV"}.get(qtype, str(qtype))
            key = f"DNS:{qname} ({type_str})"
            self.stats_counter[key] += 1
        if packet.haslayer(DNSRR):
            for i in range(packet[DNS].ancount):
                rr = packet[DNS].an[i]
                if rr.type == 1:
                    self.stats_counter[f"DNS:{rr.rrname.decode().rstrip('.')} → {rr.rdata}"] += 1

    # ========== UI HELPERS ==========

    def _insert_row(self, num, ts, cat, subcat, proto, direction, name_src, name_dst, detail, length, app):
        tags = (cat,)
        if self.displayed_packets % 2 == 0:
            tags = (cat, 'odd')

        item_id = self.tree.insert("", tk.END, values=(num, ts, cat, subcat, proto, direction, name_src, name_dst, detail, length, app), tags=tags)

        if cat in CAT_COLORS:
            self.tree.tag_configure(cat, foreground=CAT_COLORS[cat])

        self.tree.see(item_id)
        self._update_status_labels()
        return item_id

    def _update_status_labels(self):
        self.lbl_status.config(text=f"Estado: {'🟢 Capturando' if self.is_sniffing else '🔴 Detenido'} | Paquetes: {self.total_packets} | Mostrados: {self.displayed_packets}")
        if self.total_packets % 20 == 0: self._refresh_stats_tabs()

    def _refresh_stats_tabs(self):
        self.stats_tree.delete(*self.stats_tree.get_children())
        for cat, count in self.stats_counter.most_common(30):
            if cat.startswith("IP:") or cat.startswith("DNS:") or cat.startswith("App:") or cat.startswith("Port:"): continue
            self.stats_tree.insert("", tk.END, values=(cat, count))

        self.talkers_tree.delete(*self.talkers_tree.get_children())
        ip_counts = {k[3:]: v for k, v in self.stats_counter.items() if k.startswith("IP:")}
        for ip, count in sorted(ip_counts.items(), key=lambda x: x[1], reverse=True)[:40]:
            name = self.name_manager.get_name(ip)
            self.talkers_tree.insert("", tk.END, values=(ip, name if name != ip else "", count))

        self.dns_tree.delete(*self.dns_tree.get_children())
        dns_counts = {k[4:]: v for k, v in self.stats_counter.items() if k.startswith("DNS:")}
        for dom, count in sorted(dns_counts.items(), key=lambda x: x[1], reverse=True)[:40]:
            parts = dom.rsplit(" (", 1)
            domain = parts[0]
            dtype = parts[1].rstrip(")") if len(parts) > 1 else "?"
            self.dns_tree.insert("", tk.END, values=(domain, dtype, count))

        self.apps_tree.delete(*self.apps_tree.get_children())
        app_counts = {k[4:]: v for k, v in self.stats_counter.items() if k.startswith("App:")}
        for app, count in sorted(app_counts.items(), key=lambda x: x[1], reverse=True):
            self.apps_tree.insert("", tk.END, values=(app, count))

        self.ports_tree.delete(*self.ports_tree.get_children())
        port_counts = {}
        for k, v in self.stats_counter.items():
            if k.startswith("Port:"):
                port = k[5:]
                port_counts[port] = port_counts.get(port, 0) + v
        for port, count in sorted(port_counts.items(), key=lambda x: x[1], reverse=True)[:30]:
            proto = "TCP/UDP"
            self.ports_tree.insert("", tk.END, values=(port, proto, count))

    # ========== FILTROS IP RÁPIDOS (CONTEXT MENU) ==========

    def filter_by_ip(self, which):
        sel = self.tree.selection()
        if not sel: return
        data = self.packet_store.get(sel[0])
        if not data: return
        ip = data['ip_src'] if which == 'src' else data['ip_dst']
        if which == 'src':
            self.filter_src_ip = ip
        else:
            self.filter_dst_ip = ip
        self.status_var.set(f"Filtro IP {which}: {ip}")

    def clear_ip_filters(self):
        self.filter_src_ip = self.filter_dst_ip = None
        self.status_var.set("Filtros IP limpiados")

    # ========== GESTIÓN DE NOMBRES ==========

    def quick_name_ip(self, which):
        """Nombrar IP rápida desde selección actual"""
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Sin selección", "Selecciona un paquete en la tabla primero")
            return
        data = self.packet_store.get(sel[0])
        if not data: return
        ip = data['ip_src'] if which == 'src' else data['ip_dst']
        current = self.name_manager.get_name(ip)
        name = simpledialog.askstring("Nombre Personalizado", f"Nombre para {ip} ({'Origen' if which=='src' else 'Destino'}):", initialvalue=current if current != ip else "", parent=self.root)
        if name is not None:
            self.name_manager.set_name(ip, name)
            self.refresh_all_names()
            self._refresh_stats_tabs()

    def open_name_manager(self):
        NameManagerWindow(self.root, self.name_manager, self.on_names_updated, THEMES[self.current_theme])

    def on_names_updated(self):
        self.refresh_all_names()
        self._refresh_stats_tabs()

    def refresh_all_names(self):
        for item_id in self.tree.get_children():
            vals = list(self.tree.item(item_id)['values'])
            data = self.packet_store.get(item_id)
            if data:
                ip_src, ip_dst = data['ip_src'], data['ip_dst']
                vals[6] = self.name_manager.get_name(ip_src)
                vals[7] = self.name_manager.get_name(ip_dst)
                self.tree.item(item_id, values=vals)

    def set_custom_name(self, which):
        sel = self.tree.selection()
        if not sel: return
        data = self.packet_store.get(sel[0])
        if not data: return
        ip = data['ip_src'] if which == 'src' else data['ip_dst']
        current = self.name_manager.get_name(ip)
        name = simpledialog.askstring("Nombre Personalizado", f"Nombre para {ip}:", initialvalue=current if current != ip else "", parent=self.root)
        if name is not None:
            self.name_manager.set_name(ip, name)
            self.refresh_all_names()
            self._refresh_stats_tabs()

    # ========== CONTEXT MENU / DETALLE ==========

    def show_context_menu(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.context_menu.tk_popup(event.x_root, event.y_root)

    def show_packet_detail_window(self, event):
        selection = self.tree.selection()
        if not selection: return
        self.open_detail_window(selection[0])

    def open_detail_window(self, item_id):
        data = self.packet_store.get(item_id)
        if not data: return

        vals = self.tree.item(item_id)['values']
        win = tk.Toplevel(self.root)
        win.title(f"📦 Detalle Paquete #{vals[0]} - {vals[5]}")
        win.geometry("1100x750")
        win.configure(bg=THEMES[self.current_theme]['bg'])

        nb = ttk.Notebook(win)
        nb.pack(fill=tk.BOTH, expand=True, padx=8, pady=8)

        # Tab 1: Resumen
        tab_sum = ttk.Frame(nb)
        nb.add(tab_sum, text="📋 Resumen")
        txt = scrolledtext.ScrolledText(tab_sum, font=("Consolas", 9), wrap=tk.WORD,
                                       bg=THEMES[self.current_theme]['tree_bg'],
                                       fg=THEMES[self.current_theme]['tree_fg'],
                                       insertbackground=THEMES[self.current_theme]['fg'])
        txt.pack(fill=tk.BOTH, expand=True)
        cat, subcat, detail, filename, ext, mime = data['analysis']
        detected_app = data.get('detected_app')
        txt.insert(tk.END, f"═══════════════════════════════════════\n")
        txt.insert(tk.END, f"     DETALLE DE PAQUETE #{vals[0]}\n")
        txt.insert(tk.END, f"═══════════════════════════════════════\n\n")
        txt.insert(tk.END, f"⏰ Hora:          {vals[1]}\n")
        txt.insert(tk.END, f"📂 Categoría:     {vals[2]} ({vals[3]})\n")
        if detected_app: txt.insert(tk.END, f"💬 App detectada: {detected_app}\n")
        txt.insert(tk.END, f"🔧 Protocolo:     {vals[4]}\n")
        txt.insert(tk.END, f"🔗 Conexión:      {vals[5]}\n")
        txt.insert(tk.END, f"🖥️ Dispositivo →  {vals[6]} ({data['ip_src']}:{data['sport']})\n")
        txt.insert(tk.END, f"🖥️ Dispositivo →  {vals[7]} ({data['ip_dst']}:{data['dport']})\n")
        txt.insert(tk.END, f"📝 Detalle:       {vals[8]}\n")
        txt.insert(tk.END, f"📏 Tamaño:        {vals[9]} bytes\n\n")
        txt.insert(tk.END, f"─── Análisis de Contenido ───\n")
        txt.insert(tk.END, f"  Tipo MIME:      {mime or 'N/A'}\n")
        txt.insert(tk.END, f"  Archivo:        {filename or 'N/A'}\n")
        txt.insert(tk.END, f"  Ext. sugerida:  {ext or 'N/A'}\n")
        if data.get('stream_data'):
            txt.insert(tk.END, f"  🔄 Stream TCP:  Sí ({len(data['stream_data'])} bytes reensamblados)\n")
        txt.config(state=tk.DISABLED)

        # Tab 2: Payload Texto
        tab_txt = ttk.Frame(nb)
        nb.add(tab_txt, text="📝 Texto / HTML / JSON")
        txt2 = scrolledtext.ScrolledText(tab_txt, font=("Consolas", 9), wrap=tk.WORD,
                                        bg=THEMES[self.current_theme]['tree_bg'],
                                        fg=THEMES[self.current_theme]['tree_fg'],
                                        insertbackground=THEMES[self.current_theme]['fg'])
        txt2.pack(fill=tk.BOTH, expand=True)
        payload = data.get('stream_data') or data.get('relevant_payload') or data.get('payload', b'')
        try:
            text = payload[:100000].decode('utf-8', errors='replace')
            # Formatear JSON si parece JSON
            if text.strip().startswith(('{', '[')):
                try:
                    import json
                    parsed = json.loads(text)
                    text = json.dumps(parsed, indent=2, ensure_ascii=False)
                except:
                    pass
            txt2.insert(tk.END, text)
        except:
            txt2.insert(tk.END, "[No decodificable como texto UTF-8]")
        txt2.config(state=tk.DISABLED)

        # Tab 3: Hex / Binario
        tab_hex = ttk.Frame(nb)
        nb.add(tab_hex, text="🔢 Hex / Binario")
        txt3 = scrolledtext.ScrolledText(tab_hex, font=("Consolas", 8), wrap=tk.WORD,
                                        bg=THEMES[self.current_theme]['tree_bg'],
                                        fg=THEMES[self.current_theme]['tree_fg'],
                                        insertbackground=THEMES[self.current_theme]['fg'])
        txt3.pack(fill=tk.BOTH, expand=True)
        hexdump = self._hexdump(payload[:4096])
        txt3.insert(tk.END, hexdump)
        txt3.config(state=tk.DISABLED)

        # Botones acción
        btn_frame = ttk.Frame(win)
        btn_frame.pack(fill=tk.X, padx=8, pady=8)
        ttk.Button(btn_frame, text="🖼️ Ver/Guardar Imagen", command=lambda: self._save_and_open_image(data, win)).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="💾 Guardar Payload Crudo", command=lambda: self._save_raw_payload_dialog(data)).pack(side=tk.LEFT, padx=5)
        ttk.Button(btn_frame, text="📋 Copiar Todo Texto", command=lambda: self._copy_text_content(payload, win)).pack(side=tk.LEFT, padx=5)

    def _hexdump(self, data, length=16):
        result = []
        for i in range(0, len(data), length):
            chunk = data[i:i+length]
            hex_str = ' '.join(f'{b:02X}' for b in chunk)
            ascii_str = ''.join(chr(b) if 32 <= b < 127 else '.' for b in chunk)
            result.append(f'{i:08X}  {hex_str:<{length*3}}  {ascii_str}')
        return '\n'.join(result)

    def _copy_text_content(self, payload, parent):
        try:
            text = payload[:50000].decode('utf-8', errors='replace')
            self.root.clipboard_clear()
            self.root.clipboard_append(text)
            messagebox.showinfo("Copiado", "Contenido de texto copiado al portapapeles", parent=parent)
        except:
            messagebox.showerror("Error", "No se pudo copiar", parent=parent)

    def view_text_content(self):
        sel = self.tree.selection()
        if sel: self.open_detail_window(sel[0])

    def view_image_content(self):
        sel = self.tree.selection()
        if not sel: return
        data = self.packet_store.get(sel[0])
        if not data: return

        payload = data.get('stream_data') or data.get('relevant_payload') or data.get('payload', b'')
        if not payload:
            messagebox.showinfo("Vacío", "No hay payload para mostrar.")
            return

        cat, subcat, _, filename, ext, _, _ = data['analysis']

        if cat in ("Imagen", "Video", "Audio", "Multimedia") or (ext and ext in ['.jpg', '.jpeg', '.png', '.gif', '.bmp', '.webp', '.mp4', '.mp3']):
            self._save_and_open_image(data, self.root)
        else:
            if messagebox.askyesno("No es imagen", "El contenido no parece una imagen/video detectada.\n¿Guardar como archivo binario para inspeccionar?"):
                self._save_raw_payload_dialog(data)

    def _save_and_open_image(self, data, parent):
        payload = data.get('stream_data') or data.get('relevant_payload') or data.get('payload', b'')
        if not payload:
            messagebox.showinfo("Vacío", "No hay payload binario.")
            return

        cat, subcat, _, filename, ext, _, _ = data['analysis']
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"archivo_{timestamp}{ext or '.bin'}"

        filepath = filedialog.asksaveasfilename(
            parent=parent, title="Guardar archivo",
            initialfile=filename,
            defaultextension=ext or ".bin",
            filetypes=[("Imágenes", "*.jpg *.png *.gif *.bmp *.webp"),
                       ("Video", "*.mp4 *.mkv *.webm *.mov"),
                       ("Audio", "*.mp3 *.wav *.ogg *.flac"),
                       ("Todos", "*.*")]
        )
        if filepath:
            try:
                with open(filepath, 'wb') as f:
                    f.write(payload)
                messagebox.showinfo("Guardado", f"Archivo guardado en:\n{filepath}")
                if messagebox.askyesno("Abrir", "¿Abrir con visor predeterminado?"):
                    os.startfile(filepath)
            except Exception as e:
                messagebox.showerror("Error", f"No se pudo guardar: {e}")

    def save_raw_payload(self):
        sel = self.tree.selection()
        if sel:
            data = self.packet_store.get(sel[0])
            if data: self._save_raw_payload_dialog(data)

    def _save_raw_payload_dialog(self, data):
        payload = data.get('payload', b'')
        if not payload:
            messagebox.showinfo("Vacío", "No hay payload crudo.")
            return
        filepath = filedialog.asksaveasfilename(defaultextension=".bin", filetypes=[("Binario", "*.bin"), ("Todos", "*.*")])
        if filepath:
            try:
                with open(filepath, 'wb') as f: f.write(payload)
                messagebox.showinfo("OK", "Payload crudo guardado.")
            except Exception as e: messagebox.showerror("Error", str(e))

    def copy_ip(self, which):
        sel = self.tree.selection()
        if not sel: return
        data = self.packet_store.get(sel[0])
        if data:
            ip = data['ip_src'] if which == 'src' else data['ip_dst']
            self.root.clipboard_clear()
            self.root.clipboard_append(ip)
            self.status_var.set(f"IP copiada: {ip}")

    # ========== EXPORT / VERSION / CLEAR ==========

    def export_csv(self):
        filepath = filedialog.asksaveasfilename(defaultextension=".csv", filetypes=[("CSV", "*.csv")], title="Exportar tabla a CSV")
        if not filepath: return
        try:
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                cols = ["#", "Hora", "Categoría", "Subtipo", "Protocolo", "Conexión", "Dev Origen", "Dev Destino", "Detalle", "Tamaño", "App"]
                writer.writerow(cols)
                for item_id in self.tree.get_children():
                    writer.writerow(self.tree.item(item_id)['values'])
            messagebox.showinfo("Exportado", f"Datos exportados a {filepath}")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def save_version_dialog(self):
        desc = simpledialog.askstring("Versión", "Descripción de esta versión:", parent=self.root)
        if desc:
            path = self.version_mgr.save_version(__version__, desc)
            if path:
                messagebox.showinfo("Versionado", f"Versión guardada:\n{path}")
                # Mostrar historial
                self.show_version_history()
            else:
                messagebox.showerror("Error", "No se pudo guardar la versión")

    def show_version_history(self):
        versions = self.version_mgr.list_versions()
        if not versions:
            messagebox.showinfo("Historial", "No hay versiones guardadas")
            return
        win = tk.Toplevel(self.root)
        win.title("📦 Historial de Versiones")
        win.geometry("600x400")
        tree = ttk.Treeview(win, columns=("Ver", "Fecha", "Desc"), show="headings")
        tree.heading("Ver", text="Versión"); tree.heading("Fecha", text="Fecha"); tree.heading("Desc", text="Descripción")
        tree.column("Ver", width=80); tree.column("Fecha", width=140); tree.column("Desc", width=350)
        tree.pack(fill=tk.BOTH, expand=True, padx=5, pady=5)
        for v in versions:
            tree.insert("", tk.END, values=(v['version'], v['date'], v['description']))

    def show_about(self):
        """Ventana Acerca de con información de versión y autor"""
        win = tk.Toplevel(self.root)
        win.title(f"ℹ️ Acerca de {__app_name__}")
        win.geometry("480x380")
        win.resizable(False, False)
        win.transient(self.root)
        win.grab_set()

        t = THEMES[self.current_theme]
        win.configure(bg=t['bg'])

        # Centrar en pantalla
        win.update_idletasks()
        x = (win.winfo_screenwidth() // 2) - (480 // 2)
        y = (win.winfo_screenheight() // 2) - (380 // 2)
        win.geometry(f"480x380+{x}+{y}")

        # Icono de la app
        try:
            icon_path = os.path.join(os.path.dirname(__file__), "icono.ico")
            if os.path.exists(icon_path):
                win.iconbitmap(icon_path)
        except:
            pass

        # Contenido
        main_frame = ttk.Frame(win, padding=20)
        main_frame.pack(fill=tk.BOTH, expand=True)

        # Logo/Título
        ttk.Label(main_frame, text=__app_name__, font=("Segoe UI", 16, "bold")).pack(pady=(0, 5))
        ttk.Label(main_frame, text=f"Versión {__version__}", font=("Segoe UI", 11)).pack(pady=(0, 15))

        # Separador
        ttk.Separator(main_frame, orient=tk.HORIZONTAL).pack(fill=tk.X, pady=10)

        # Información
        info_text = (
            f"Fecha de compilación: {__version_date__}\n"
            f"Autor: {__author__}\n\n"
            "Descripción:\n"
            "Analizador de tráfico de red pasivo para diagnóstico,\n"
            "auditoría y análisis de seguridad en redes internas.\n\n"
            "Características:\n"
            "• Captura completa de paquetes (sin filtro BPF restrictivo)\n"
            "• Clasificación automática: imágenes, documentos, video, audio,\n"
            "  archivos comprimidos, ejecutables, DNS, ICMP, ARP, DHCP\n"
            "• Detección de aplicaciones: WhatsApp, Telegram, Discord, etc.\n"
            "• Reensamblaje de streams TCP (HTTP)\n"
            "• Mapeo manual IP → Nombre de dispositivo\n"
            "• Filtros dinámicos por categoría, IP, puerto\n"
            "• Exportación CSV, versionado de código\n"
            "• Tema Oscuro / Claro\n\n"
            "Tecnologías: Python 3, Scapy, Tkinter, Npcap\n"
            "Licencia: Uso educativo y auditoría autorizada"
        )

        txt = scrolledtext.ScrolledText(main_frame, wrap=tk.WORD, font=("Segoe UI", 9),
                                       height=16, width=55,
                                       bg=t['tree_bg'], fg=t['tree_fg'],
                                       insertbackground=t['fg'],
                                       relief="flat", borderwidth=0)
        txt.pack(fill=tk.BOTH, expand=True, pady=10)
        txt.insert(tk.END, info_text)
        txt.config(state=tk.DISABLED)

        # Botón cerrar
        ttk.Button(main_frame, text="Cerrar", command=win.destroy, style="Accent.TButton").pack(pady=(5, 0))

    def clear_table(self):
        self.tree.delete(*self.tree.get_children())
        self.packet_store.clear()
        self.displayed_packets = 0
        self._update_status_labels()


# ============================================================
# MAIN
# ============================================================

def main():
    root = tk.Tk()
    # Icono de la aplicación
    try:
        icon_path = os.path.join(os.path.dirname(__file__), "icono.ico")
        if os.path.exists(icon_path):
            root.iconbitmap(icon_path)
    except:
        pass

    if sys.platform == "win32":
        try:
            is_admin = ctypes.windll.shell32.IsUserAnAdmin()
            if not is_admin:
                messagebox.showwarning("Permisos", "⚠️ No se detectaron permisos de Administrador.\nLa captura de paquetes FALLARÁ.\n\nCierra y ejecuta PowerShell/VS Code como Administrador.")
        except: pass

    app = ProSnifferApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()