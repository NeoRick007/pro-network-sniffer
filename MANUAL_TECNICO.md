# 🔧 Manual Técnico — Pro Network Sniffer v2.1.0

> **Referencia para desarrolladores, auditores y extensores**  
> Autor: Ricardo Rodriguez Fuentes | Fecha: 2026-11-28 | Python 3.11+ | Windows 10/11 x64

---

## 📐 Arquitectura General

```
┌─────────────────────────────────────────────────────────────────────────────┐
│                         ProSnifferApp (Tkinter MainLoop)                     │
├─────────────────────────────────────────────────────────────────────────────┤
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────┐  ┌─────────────────┐   │
│  │ Capture     │  │ Packet Queue │  │ UI Processor│  │ Packet Store    │   │
│  │ Thread      │──▶│ (thread-safe)│──▶│ (30ms tick) │──▶│ (dict: iid→data)│   │
│  │ (scapy.sniff)│  │ queue.Queue  │  │ root.after  │  │ + Treeview iids │   │
│  └─────────────┘  └──────────────┘  └─────────────┘  └─────────────────┘   │
│         │                │                │                    │            │
│         ▼                ▼                ▼                    ▼            │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                    ANALYSIS PIPELINE                                │   │
│  │  Raw Packet → Proto Parse → TCP Reassembly → Payload Analysis      │   │
│  │                    ↓                        ↓                       │   │
│  │            Magic Bytes / MIME / HTTP / FTP / SMB / DNS / ICMP       │   │
│  │                    ↓                        ↓                       │   │
│  │              Category + Subtype + App Detection + Metadata          │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
│                                    │                                        │
│                                    ▼                                        │
│  ┌─────────────────────────────────────────────────────────────────────┐   │
│  │                      UI COMPONENTS                                  │   │
│  │  Treeview (11 cols) │ Stats Notebook (5 tabs) │ Category Filter    │   │
│  │  Context Menu       │ Detail Window (3 tabs)  │ Name Manager       │   │
│  └─────────────────────────────────────────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────────────┘
```

---

## 🧩 Módulos Principales

### 1. `ProSnifferApp` — Clase Principal (`sniffer_pro.py:650+`)
- **Responsabilidad**: Orquestación completa, ciclo de vida, UI, estado global
- **Atributos clave**:
  ```python
  self.is_sniffing: bool              # Estado captura
  self.packet_queue: queue.Queue      # Comunicación thread-safe
  self.packet_store: dict             # iid → {packet, payload, analysis, meta}
  self.stats_counter: Counter         # Estadísticas agregadas
  self.name_manager: CustomNameManager # Persistencia IP→Nombre
  self.reassembler: TCPStreamReassembler # Reensamblaje HTTP
  self.filter_category_enabled: dict  # Filtros UI por categoría
  self.capture_all_traffic: bool      # True = sin BPF filter
  ```

### 2. `CustomNameManager` (`sniffer_pro.py:380+`)
- **Persistencia**: JSON en `%USERPROFILE%\.sniffer_custom_names.json`
- **Thread-safe**: `threading.Lock`
- **API**:
  ```python
  get_name(ip: str) -> str           # Retorna nombre o IP si no existe
  set_name(ip: str, name: str) -> None
  get_all() -> dict
  import_csv(path) / export_csv(path)
  ```

### 3. `TCPStreamReassembler` (`sniffer_pro.py:420+`)
- **Bidireccional**: Rastrea flujo por 4-tupla ordenada (src, sport, dst, dport)
- **Basado en secuencia**: Acumula payloads TCP en orden, maneja gaps (rellena con `\x00`)
- **Límites**: Máx 1000 streams concurrentes (LRU eviction)
- **Retorna**: `bytes` reensamblado en FIN, o `None` si incompleto

### 4. `CategoryFilterPanel` (`sniffer_pro.py:570+`)
- **UI dinámica**: Canvas + Scrollbar + Grid de Checkbuttons (2 columnas)
- **Callbacks**: `app.update_category_filters({cat: bool})` en cada cambio
- **Presets**: `select_all()`, `select_none()`, `select_files_only()`, `select_messaging_only()`

### 5. `NameManagerWindow` (`sniffer_pro.py:460+`)
- **CRUD completo**: Treeview + botones + import/export CSV
- **Callback**: `on_update_callback()` para refrescar tabla principal

---

## 🔬 Pipeline de Análisis — `analyze_payload_full()`

```python
def analyze_payload_full(payload_bytes, sport, dport, reassembled=False):
    """
    Retorna: (category, subcat, detail, filename, ext, mime, relevant_payload, detected_app)
    """
    # 1. HTTP (puertos 80, 443, 8080, 8000, 3000, 5000, etc.)
    #    - Parse headers: Content-Type, Content-Disposition, Host, URI, Method
    #    - Body extraction (post headers)
    #    - Magic bytes en body si no hay Content-Type
    #    - App detection por Host header (whatsapp.net, telegram.org, etc.)
    
    # 2. FTP (puertos 20, 21)
    #    - Comandos RETR/STOR/LIST → filename
    
    # 3. SMB (puertos 445, 139)
    #    - Signature \xfeSMB / \xffSMB
    
    # 4. DNS (puerto 53) — manejado aparte en _parse_dns()
    
    # 5. Magic Bytes (MAGIC_SIGNATURES dict)
    #    - 25+ firmas: JPEG, PNG, GIF, MP4, PDF, ZIP, RAR, 7Z, EXE, ELF, MP3, etc.
    
    # 6. Texto plano detectable (JSON, XML, HTML, scripts)
    
    # 7. Well-known ports mapping (22, 23, 25, 110, 143, 993, 995, 3306, 5432, 6379, 27017)
```

### Constantes de Clasificación

| Diccionario | Propósito | Entradas |
|-------------|-----------|----------|
| `MAGIC_SIGNATURES` | Firmas binarias → (categoría, subtipo, extensión) | 25+ |
| `ALL_CATEGORIES` | Lista ordenada de 20 categorías para UI | 20 |
| `CAT_COLORS` | Hex color por categoría (Treeview tags) | 20 |
| `MIME_CATEGORIES` | MIME type → (categoría, subtipo) | 15+ |
| `EXT_CATEGORIES` | Extensión → categoría | 8 grupos |
| `MESSAGING_DOMAINS` | Dominio → nombre app legible | 15+ |

---

## 🎨 Sistema de Temas

```python
THEMES = {
    'dark': { bg, fg, select_bg, tree_bg, tree_alt, header_bg, btn_bg, accent, ... },
    'light': { ... }
}
```
- Aplicado via `ttk.Style.configure()` en `_apply_theme()`
- Tags de color por categoría: `style.configure(f"{cat}.Treeview", foreground=CAT_COLORS[cat])`
- Toggle: `self.current_theme = 'light' if self.current_theme == 'dark' else 'dark'`

---

## 📦 Empaquetado — PyInstaller

### Spec efectivo (generado automáticamente)
```bash
pyinstaller --onefile --windowed \
  --name "ProSniffer_v2.1.0" \
  --icon=icono.ico \
  --add-data "sniffer_versions;sniffer_versions" \
  --add-data "icono.ico;." \
  --hidden-import=scapy.all \
  --hidden-import=scapy.layers.http \
  --hidden-import=scapy.layers.dns \
  --hidden-import=scapy.layers.dhcp \
  --hidden-import=scapy.layers.inet \
  --hidden-import=tkinter ... \
  sniffer_pro.py
```

### Runtime hooks incluidos
- `pyi_rth_inspect`, `pyi_rth_multiprocessing`, `pyi_rth_pkgutil`, `pyi_rth__tkinter`

### Tamaño resultante
- ~17.8 MB (single-file, incluye Python 3.15 + Scapy + Tkinter + dependencias)

---

## 🔌 Extensibilidad — Puntos de Inserción

### Añadir nueva categoría
1. Agregar a `ALL_CATEGORIES` (lista)
2. Agregar color a `CAT_COLORS`
3. Agregar firmas a `MAGIC_SIGNATURES` si es binario
4. Agregar MIME a `MIME_CATEGORIES` si es HTTP
5. Agregar extensiones a `EXT_CATEGORIES`
6. El panel de filtros y stats se actualizan solos

### Añadir detección de nueva app
```python
# En analyze_payload_full(), sección HTTP Host parsing:
MESSAGING_DOMAINS = {
    'nuevo.dominio.com': 'MiApp',
    'api.miapp.com': 'MiApp API',
}
```

### Añadir nuevo protocolo (ej: MQTT, CoAP, Modbus)
1. Detectar puerto en `_analyze_and_enqueue()` → `proto_name = "MQTT"`
2. En `analyze_payload_full()`, añadir bloque `if sport in (1883, 8883) or dport in ...:`
3. Parsear payload según especificación del protocolo
4. Retornar `(category, subcat, detail, ...)`

### Hook personalizado post-captura
```python
# En _analyze_and_enqueue(), después de analysis:
if category == "TuCategoria":
    self.custom_callback(packet, analysis_data)
```

---

## 🧪 Testing y Debugging

### Ejecutar desde fuente (desarrollo)
```bash
cd C:\Users\Administrador\Desktop\Proyectos_c_IA\programacion
python sniffer_pro.py
```

### Verificar sintaxis
```bash
python -m py_compile sniffer_pro.py
```

### Logs de PyInstaller (build)
```
build/ProSniffer_v2.1.0/warn-ProSniffer_v2.1.0.txt   # Imports faltantes, warnings
build/ProSniffer_v2.1.0/xref-ProSniffer_v2.1.0.html  # Cross-reference graph
```

### Debug captura (consola)
```python
# En _sniff_loop(), temporalmente:
sniff(prn=lambda p: print(p.summary()), store=False, count=10)
```

---

## ⚡ Rendimiento y Optimizaciones

| Componente | Estrategia | Parámetro |
|------------|------------|-----------|
| Queue processor | Batch processing cada 30ms | `processed < 250` por tick |
| Packet store | Límite duro de filas en Treeview | `self.max_rows = 10000` |
| TCP Reassembler | LRU eviction | `max_streams = 1000` |
| Stats refresh | Cada 20 paquetes | `if self.total_packets % 20 == 0` |
| Capture filter | **Ninguno a nivel BPF** (captura todo) | `capture_all_traffic = True` |
| UI filter | Post-captura, O(1) por categoría | `filter_category_enabled[cat]` |

### Cuellos de botella conocidos
1. **Scapy parsing** ~40% CPU en tráfico alto (>500 pps)
2. **Treeview insertion** ~30% (mitigado con `max_rows` y batch)
3. **Magic bytes scan** ~15% (lineal sobre 25 firmas)
4. **DNS parsing** ~10% (solo paquetes puerto 53)

### Optimizaciones futuras
- Migrar parsing a `dpkt` o `pyshark` (más rápido que Scapy)
- `Treeview` virtualizado (solo renderizar visibles)
- `multiprocessing` para análisis pesado (offload a proceso separado)
- BPF filter opcional para alto volumen (`tcp port 80 or 443 or 53`)

---

## 🔒 Seguridad y Hardening

### Superficie de ataque
| Vector | Mitigación |
|--------|------------|
| Payload malicioso en `analyze_payload_full` | `decode('utf-8', errors='ignore')`, `[:4096]` limits, no `eval()` |
| ZIP bomb en magic bytes | Solo lectura de headers (primeros 262 bytes) |
| DoS via packet flood | `max_rows=10000`, queue batch limit 250/tick |
| Path traversal en export/guardar | `filedialog` nativo, validación `os.path` |
| Inyección en CSV export | `csv.writer` escapa automáticamente |

### Principio de menor privilegio
- **Solo captura pasiva** — no inyecta, no modifica, no envía paquetes
- **Requiere Admin** solo por raw sockets (Npcap)
- **Sin red saliente** — no "llama a casa", no telemetría

---

## 📂 Estructura de Archivos

```
programacion/
├── sniffer_pro.py           # Fuente principal (~1550 líneas)
├── sniffer_v2.py            # Copia desarrollo
├── icono.jpg / icono.ico    # Assets gráficos
├── run_sniffer_admin.bat    # Launcher portable
├── MANUAL_USUARIO.md        # Este manual (usuario)
├── MANUAL_TECNICO.md        # Este archivo (dev)
├── sniffer_versions/        # Backups versionados
│   ├── versions.json        # Metadatos
│   └── sniffer_vX.Y.Z_*.py
└── dist/                    # Output PyInstaller
    ├── ProSniffer_v2.1.0.exe
    └── run_sniffer_admin.bat
```

---

## 🧬 Versionado y Changelog

### Esquema de versiones
`MAJOR.MINOR.PATCH` — SemVer-like
- **MAJOR**: Cambios breaking UI/API, nueva arquitectura
- **MINOR**: Features nuevas (categorías, protocolos, UI tabs)
- **PATCH**: Bugfixes, optimizaciones, docs

### Historial
| Versión | Fecha | Cambios clave |
|---------|-------|---------------|
| 2.1.0 | 2026-11-28 | Captura TODO, filtros categoría UI, WhatsApp detection, icono, .bat auto-admin, About dialog, versionado |
| 2.0.0 | 2026-11-27 | Dark/Light, filtro relevante, CustomNameManager, context menu, TCP reassembly, magic bytes |
| 1.x | 2026-11-26 | Prototipo inicial, tabla básica, captura con BPF |

### Auto-backup
```python
# En ProSnifferApp.__init__:
self.version_mgr = VersionManager(__file__)
self._auto_save_version("initial")

# Botón 📦 Versionar Código → save_version_dialog() → prompt descripción
```

---

## 🛠️ Dependencias (requirements.txt)

```txt
scapy>=2.5.0
# Stdlib only: tkinter, threading, queue, collections, datetime, 
#              ipaddress, socket, re, os, sys, ctypes, json, csv,
#              shutil, tempfile, urllib.parse, html
```

### Npcap (externo, runtime)
- Versión mínima: 1.70+
- Modo: **WinPcap API-compatible Mode** obligatorio
- Verificación en `.bat`: `reg query HKLM\SOFTWARE\Npcap /v Version`

---

## 📡 Captura — Detalles de Implementación

### Modo "Capturar TODO" (default)
```python
# _sniff_loop():
if self.capture_all_traffic:
    sniff(prn=self._packet_callback, stop_filter=lambda p: not self.is_sniffing, store=False)
else:
    bpf_filter = "tcp or udp or icmp or arp"
    sniff(prn=self._packet_callback, stop_filter=lambda p: not self.is_sniffing, store=False, filter=bpf_filter)
```
- **Sin BPF** = NDIS captura todo en capa 2 (incluye ARP, IPv6, VLAN, etc.)
- Filtro real se aplica en `_analyze_and_enqueue()` → `_passes_filters()` + `filter_category_enabled`

### Callback de paquete
```python
def _packet_callback(self, packet):
    if not self.is_sniffing: return
    self.packet_queue.put(("PACKET", packet))  # No pre-filtro agresivo
```

### Procesador de cola (30ms tick)
```python
def _process_queue(self):
    processed = 0
    while not self.packet_queue.empty() and processed < 250:
        msg_type, data = self.packet_queue.get_nowait()
        if msg_type == "PACKET":
            self._analyze_and_enqueue(data)
        # ... ERROR_PERM, ERROR
        processed += 1
    self.root.after(30, self._process_queue)
```

---

## 🧪 APIs Internas — Referencia Rápida

### `ProSnifferApp`
| Método | Descripción |
|--------|-------------|
| `start_capture()` | Lanza thread `_sniff_loop()` |
| `stop_capture()` | Setea `is_sniffing=False` |
| `_analyze_and_enqueue(packet)` | Pipeline completo → inserta en Treeview |
| `_passes_filters(ip_src, ip_dst, sport, dport)` | Filtros IP/CIDR/Puerto usuario |
| `update_category_filters(dict)` | Actualiza `filter_category_enabled` |
| `refresh_all_names()` | Recorre Treeview y actualiza columnas nombre |
| `_refresh_stats_tabs()` | Recalcula 5 pestañas stats desde `stats_counter` |
| `show_about()` | Ventana ℹ️ con metadata |
| `export_csv()` | `csv.writer` sobre `tree.get_children()` |

### `CustomNameManager`
| Método | Descripción |
|--------|-------------|
| `get_name(ip)` | Thread-safe, retorna str |
| `set_name(ip, name)` | Persiste a JSON automáticamente |
| `import_csv(path)` | Espera columnas "IP" y "Nombre"/"Host" |
| `export_csv(path)` | Escribe header + filas ordenadas |

### `TCPStreamReassembler`
| Método | Descripción |
|--------|-------------|
| `add_packet(packet)` | Retorna `bytes` reensamblado en FIN, `None` si incompleto |
| `_flow_key(ip1, p1, ip2, p2)` | Normaliza bidireccional (orden lexicográfico) |

---

## 🐛 Known Issues / TODO

| Issue | Severidad | Workaround / Plan |
|-------|-----------|-------------------|
| Scapy `HTTPRequest`/`HTTPResponse` import variable | Media | Try/except en imports (hecho) |
| IPv6 parsing limitado | Baja | Scapy soporta, pero UI solo muestra IPv4 en columnas |
| TLS SNI parsing no implementado | Media | Añadir `scapy.layers.tls` + parse ClientHello |
| Treeview lag >5000 filas | Alta | Virtual list / pagination / max_rows=10000 |
| No persiste geometría ventana | Baja | Guardar `root.geometry()` en JSON |
| Theme toggle no actualiza `CategoryFilterPanel` colors completamente | Baja | Recrear panel (hecho parcial) |

---

## 📜 Licencia y Uso

```
Pro Network Sniffer v2.1.0
Copyright (c) 2026 Ricardo Rodriguez Fuentes

Uso permitido:
- Auditoría de redes propias / autorizadas
- Educación, investigación, diagnóstico
- Desarrollo de extensiones (código abierto)

NO permitido:
- Intercepción no autorizada (Art. 197 CP España, CFAA US, LGPD Brasil, etc.)
- Distribución como malware/spyware
- Uso en entornos sin consentimiento informado

EL USUARIO ASUME TODA RESPONSABILIDAD LEGAL.
```

---

## 📚 Referencias Técnicas

- **Scapy Docs**: <https://scapy.readthedocs.io/>
- **Npcap Guide**: <https://npcap.com/guide.html>
- **Tkinter Reference**: <https://tkdocs.com/>
- **PyInstaller Manual**: <https://pyinstaller.org/en/stable/>
- **Magic Numbers**: <https://en.wikipedia.org/wiki/List_of_file_signatures>
- **IANA Port Numbers**: <https://www.iana.org/assignments/service-names-port-numbers/>
- **RFC 791 (IP)**, **RFC 793 (TCP)**, **RFC 768 (UDP)**, **RFC 1035 (DNS)**

---

*Fin del Manual Técnico — v2.1.0*