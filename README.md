# Pro Network Sniffer v2.1.0

![Version](https://img.shields.io/badge/version-2.1.0-blue)
![License](https://img.shields.io/badge/license-Custom-orange)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-lightgrey)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![Status](https://img.shields.io/badge/status-En%20desarrollo%20activo-brightgreen)
![PRs Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen)
![Issues](https://img.shields.io/github/issues/NeoRick007/pro-network-sniffer)
![Stars](https://img.shields.io/github/stars/NeoRick007/pro-network-sniffer?style=social)

> **Análisis de tráfico de red para diagnóstico y auditoría interna**  
> Autor: Ricardo Rodriguez Fuentes | Fecha: 2026-11-28

---

## 🚀 Inicio Rápido

### 📥 Descargar el Ejecutable (Recomendado)

> **El ejecutable portable está en la carpeta `dist/` del repositorio.**

| Opción | Descripción |
|--------|-------------|
| **📦 Release** | Ve a [Releases](https://github.com/NeoRick007/pro-network-sniffer/releases) → descarga `ProSniffer_v2.1.0.exe` + `run_sniffer_admin.bat` |
| **📁 Directo** | Navega a la carpeta [`dist/`](https://github.com/NeoRick007/pro-network-sniffer/tree/main/dist) → clic en `ProSniffer_v2.1.0.exe` → **Raw** → guarda |
| **🔧 Clonar todo** | `git clone https://github.com/NeoRick007/pro-network-sniffer.git` → usa `dist/ProSniffer_v2.1.0.exe` |

### Requisitos previos
| Requisito | Acción |
|-----------|--------|
| Windows 10/11 (64 bits) | ✅ Ya lo tienes |
| **Npcap** instalado | Descargar de <https://npcap.com> → marcar **"Install Npcap in WinPcap API-compatible Mode"** |
| **Permisos de Administrador** | Usar el lanzador `run_sniffer_admin.bat` (hace todo automático) |

### Ejecutar
1. Copia los archivos de `dist/` (`ProSniffer_v2.1.0.exe` + `run_sniffer_admin.bat`) a tu PC/USB
2. **Doble clic en `run_sniffer_admin.bat`**
3. Acepta la ventana UAC ("Sí, permitir cambios")
4. ¡Listo! Se abre la interfaz gráfica

---

## ✨ Características Principales

- **Captura TODO el tráfico** — Sin filtro BPF a nivel de driver, filtrado post-captura en UI
- **Clasificación inteligente** — 20 categorías: Imagen, Video, Audio, Documento, Comprimido, Ejecutable, Mensajería, DNS, HTTP, TLS, etc.
- **Detección por Magic Bytes** — 25+ firmas binarias (JPEG, PNG, MP4, PDF, ZIP, RAR, EXE, etc.)
- **Análisis HTTP/FTP/SMB/DNS** — Headers, métodos, filenames, comandos, queries
- **Reensamblaje TCP** — Reconstruye streams HTTP bidireccionales
- **Nombres personalizados IP** — Mapeo manual IP→Nombre con persistencia JSON + import/export CSV
- **Filtros dinámicos por categoría** — Panel lateral con checkboxes + presets (Solo Archivos, Solo Mensajería)
- **Visualización de contenido** — Ver/guardar imágenes, ver texto/HTML/hex, exportar payloads crudos
- **Estadísticas en tiempo real** — 5 pestañas: Categorías, Top IPs, DNS, Apps detectadas, Puertos
- **Tema Claro/Oscuro** — Toggle instantáneo
- **Detección de Apps** — WhatsApp, Telegram, Discord, etc. por dominios/patrones (solo metadatos, contenido cifrado)
- **Portable** — `.exe` single-file (~17.8 MB) + launcher `.bat` con auto-elevación
- **Versionado automático** — Backups en `sniffer_versions/`

---

## 📦 Estructura del Proyecto

```
programacion/
├── sniffer_pro.py           # Fuente principal (~1550 líneas)
├── sniffer_v2.py            # Copia desarrollo
├── icono.jpg / icono.ico    # Assets gráficos
├── run_sniffer_admin.bat    # Launcher portable con auto-elevación
├── MANUAL_USUARIO.md        # Manual nivel usuario
├── MANUAL_USUARIO.docx      # Manual nivel usuario (Word)
├── MANUAL_TECNICO.md        # Manual nivel técnico/desarrollador
├── MANUAL_TECNICO.docx      # Manual nivel técnico (Word)
├── md_to_docx.py            # Conversor Markdown→Word
├── sniffer_versions/        # Backups versionados
│   ├── versions.json        # Metadatos
│   └── sniffer_vX.Y.Z_*.py
└── dist/                    # Output PyInstaller
    ├── ProSniffer_v2.1.0.exe
    └── run_sniffer_admin.bat
```

---

## 🎯 Capturas de Pantalla

*(Agregar capturas cuando se suba a GitHub)*

---

## 🔧 Desarrollo

### Ejecutar desde fuente
```bash
cd programacion
python sniffer_pro.py
```

### Verificar sintaxis
```bash
python -m py_compile sniffer_pro.py
```

### Construir .exe (PyInstaller)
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
  --hidden-import=tkinter \
  --hidden-import=tkinter.ttk \
  --hidden-import=tkinter.filedialog \
  --hidden-import=tkinter.messagebox \
  --hidden-import=tkinter.colorchooser \
  sniffer_pro.py
```

---

## ⚖️ Uso Legal y Ético

> **Este software es para:**
> - ✅ Auditoría de **tu propia red** (casa, lab, empresa con autorización)
> - ✅ Diagnóstico de problemas de red
> - ✅ Análisis de seguridad **autorizado** (pentesting con scope firmado)
> - ✅ Educación / aprendizaje de protocolos de red
>
> **NO usar para:**
> - ❌ Interceptar tráfico de redes ajenas sin permiso
> - ❌ Espiar dispositivos de otros usuarios
> - ❌ Exfiltración de datos
> - ❌ Cualquier actividad ilegal en tu jurisdicción
>
> **Responsabilidad**: El usuario es responsable del uso que haga de esta herramienta.

---

## 📚 Documentación

| Archivo | Descripción |
|---------|-------------|
| `MANUAL_USUARIO.md` / `.docx` | Guía completa para usuarios finales |
| `MANUAL_TECNICO.md` / `.docx` | Referencia para desarrolladores y auditores |

---

## 📜 Licencia

```
Pro Network Sniffer v2.1.0
Copyright (c) 2026 Ricardo Rodriguez Fuentes

Uso permitido: Auditoría propia, diagnóstico, pentesting autorizado, educación.
NO permitido: Intercepción no autorizada, spyware, actividades ilegales.
EL USUARIO ASUME TODA RESPONSABILIDAD LEGAL.
```

---

## 📞 Contacto

- **Autor**: Ricardo Rodriguez Fuentes
- **Versión**: 2.1.0 (2026-11-28)

---

## 🤝 Comunidad y Contribuciones

![Discussions](https://img.shields.io/github/discussions/NeoRick007/pro-network-sniffer)
![Contributors](https://img.shields.io/github/contributors/NeoRick007/pro-network-sniffer)
![Last Commit](https://img.shields.io/github/last-commit/NeoRick007/pro-network-sniffer)

> **Este proyecto está en constante mejora.**  
> Si usas la herramienta, encuentras un bug, tienes una idea o simplemente quieres saludar: **¡tu feedback es bienvenido!**

### 💬 ¿Cómo participar?

| Canal | Para qué sirve |
|-------|----------------|
| 🐛 **[Issues](https://github.com/NeoRick007/pro-network-sniffer/issues)** | Reportar bugs, pedir features, preguntar dudas técnicas |
| 💡 **[Discussions](https://github.com/NeoRick007/pro-network-sniffer/discussions)** | Ideas, sugerencias, mostrar casos de uso, charla general |
| 📧 **Email** | Contacto directo: `ricardo.rodriguez.fuentes@proton.me` |

### 🎯 Cosas en las que puedes ayudar

- **Probar en distintos entornos** (Windows 10/11, distintas redes, con/sin Npcap)
- **Reportar falsos positivos/negativos** en la clasificación de protocolos
- **Sugerir nuevas categorías** o magic bytes para detección de archivos
- **Mejorar la UI/UX** (temas, atajos, accesibilidad)
- **Documentación**: traducir, corregir, añadir ejemplos
- **Compartir el proyecto** si te resulta útil ⭐

### 🙏 Agradecimientos

Gracias a todos los que prueban, reportan y sugieren. Cada mensaje ayuda a que **Pro Network Sniffer** sea más robusto y útil para la comunidad.

> **¿Te gustó el proyecto?** Dale una ⭐ en el repo — motiva a seguir mejorando.