# 📖 Manual de Usuario — Pro Network Sniffer v2.1.0

> **Análisis de tráfico de red para diagnóstico y auditoría interna**  
> Autor: Ricardo Rodriguez Fuentes | Fecha: 2026-11-28

---

## 🚀 Inicio Rápido

### Requisitos previos
| Requisito | Acción |
|-----------|--------|
| Windows 10/11 (64 bits) | ✅ Ya lo tienes |
| **Npcap** instalado | Descargar de <https://npcap.com> → marcar **"Install Npcap in WinPcap API-compatible Mode"** |
| **Permisos de Administrador** | Usar el lanzador `run_sniffer_admin.bat` (hace todo automático) |

### Ejecutar
1. Copia la carpeta `dist/` a tu PC/USB
2. **Doble clic en `run_sniffer_admin.bat`**
3. Acepta la ventana UAC ("Sí, permitir cambios")
4. ¡Listo! Se abre la interfaz gráfica

---

## 🖥️ Interfaz Principal — Guía Visual

```
┌─────────────────────────────────────────────────────────────────────────────┐
│ TOOLBAR SUPERIOR                                                            │
├──────────┬──────────────┬─────────────────┬─────────────┬────────┬────────┤
│ 🎬 Captura│ 🖥️ Dispositivos│ ⚡ Acciones      │ 🎨 Tema     │ Estado │
│ ▶ Iniciar │ ➕ Nombrar IP  │ 🗑 Limpiar      │ ☀️/🌙 Modo  │ 🟢/🔴  │
│ ⏹ Detener │ ➕ Nombrar IP  │ 💾 Exportar CSV │             │ Paqs   │
│ ☑️ Todo   │ 📋 Gestor      │ 📦 Versionar    │             │ Mostr. │
└──────────┴──────────────┴─────────────────┴─────────────┴────────┘
├─────────────────────────────────────┬─────────────────────────────────┤
│         TABLA PRINCIPAL             │  ESTADÍSTICAS (pestañas)        │
│  #  Hora  Cat  Tipo  Proto  Origen→ │  📊 Categorías  🗣 Top IPs      │
│  1 10:00 Img  JPEG  TCP  192.168.1.│  🌐 DNS         💬 Apps          │
│  2 10:01 Doc  PDF   TCP  10.0.0.5  │  🔌 Puertos                    │
│  ...                                │                                 │
├─────────────────────────────────────┴─────────────────────────────────┤
│ FILTROS POR CATEGORÍA (panel izquierdo, scroll)                       │
│ ☑️ Imagen  ☑️ Video  ☑️ Audio  ☑️ Documento  ☑️ Comprimido  ...       │
│ [☑️ Todas] [☐ Ninguna] [🔍 Solo Archivos] [💬 Solo Mensajería]         │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 🎯 Botones y Funciones — Explicación Sencilla

### 🎬 Grupo **Captura**
| Botón | Qué hace | Cuándo usarlo |
|-------|----------|---------------|
| **▶ Iniciar Captura** | Comienza a escuchar **todo** el tráfico de tu tarjeta de red | Al abrir la app, para empezar a ver paquetes |
| **⏹ Detener** | Para la captura, guarda lo capturado en memoria | Cuando terminas de analizar, para guardar CPU |
| **☑️ Capturar TODO** | **Activado por defecto**. No filtra nada a nivel de driver | Siempre (ver *Nota importante* abajo) |

> ⚠️ **Nota importante**: "Capturar TODO" significa que el driver recibe **absolutamente todos los paquetes** (ARP, ICMP, DNS, TCP, UDP, etc.). El filtrado se hace **después** en la interfaz (checkboxes de categoría). Así no pierdes nada.

---

### 🖥️ Grupo **Dispositivos (IP → Nombre)**
| Botón | Qué hace | Ejemplo |
|-------|----------|---------|
| **➕ Nombrar IP Origen** | Pone nombre personalizado a la IP **origen** del paquete seleccionado | Seleccionas fila → clic → escribes "Tablet Juan" → esa IP se muestra como "Tablet Juan" en toda la app |
| **➕ Nombrar IP Destino** | Igual pero para la IP **destino** | Útil para identificar servidores, routers, etc. |
| **📋 Gestor Completo** | Abre ventana con lista de todos los nombres, importar/exportar CSV | Para gestionar muchos dispositivos a la vez |

> 💡 **Tip**: Los nombres se guardan automáticamente en `%USERPROFILE%\.sniffer_custom_names.json` → persisten entre reinicios.

---

### ⚡ Grupo **Acciones**
| Botón | Qué hace |
|-------|----------|
| **🗑 Limpiar Tabla** | Borra todas las filas de la tabla principal y estadísticas (no afecta nombres guardados) |
| **💾 Exportar CSV** | Guarda la tabla actual a `.csv` para Excel/análisis externo |
| **📦 Versionar Código** | Crea backup versionado del código fuente en `sniffer_versions/` (solo para desarrollo) |
| **ℹ️ Acerca de** | Ventana con versión, fecha, autor, descripción completa |

---

### 🎨 Grupo **Tema**
| Botón | Qué hace |
|-------|----------|
| **☀️ Modo Claro / 🌙 Modo Oscuro** | Cambia toda la interfaz (tabla, paneles, menús) entre tema claro y oscuro |

---

## 📋 Tabla Principal — Columnas

| Columna | Qué muestra | Ejemplo |
|---------|-------------|---------|
| **#** | Número de paquete capturado (orden de llegada) | 1, 2, 3... |
| **Hora** | Timestamp con milisegundos | 14:32:15.123 |
| **Categoría** | Tipo de contenido detectado (con color) | 🟢 Imagen, 🔵 Video, 🟣 Audio, 🟠 Documento... |
| **Tipo/Subtipo** | Detalle del formato o protocolo | JPEG, PNG, PDF, MP4, DNS-A, HTTP, TLS... |
| **Protocolo** | Capa 4 | TCP, UDP, ICMP, ARP, DHCP |
| **Origen → Destino** | IP:puerto → IP:puerto | 192.168.1.45:52432 → 157.240.10.20:443 |
| **Dispositivo Origen** | Nombre personalizado (o IP si no hay nombre) | "Tablet Juan" |
| **Dispositivo Destino** | Nombre personalizado (o IP si no hay nombre) | "WhatsApp Server" |
| **Detalle / Archivo** | Info extra: HTTP method/URL, filename, magic bytes | `HTTP GET /image.jpg` \| `Magic: JPEG` |
| **Tamaño** | Bytes del paquete | 1514 |
| **App** | Aplicación detectada por dominio/patrón | WhatsApp, Telegram, Discord, N/A |

---

## 🎯 Panel de Filtros por Categoría (Izquierda)

- **Checkboxes de 20 categorías** → Marca/desmarca para mostrar/ocultar en tiempo real
- **Botones rápidos**:
  - ☑️ **Todas** → Activa todas
  - ☐ **Ninguna** → Desactiva todas (tabla vacía)
  - 🔍 **Solo Archivos** → Solo Imagen, Video, Audio, Documento, Comprimido, Ejecutable, etc.
  - 💬 **Solo Mensajería** → Solo tráfico de WhatsApp, Telegram, Discord, etc.
- Cada categoría tiene su **color identificador** (igual que en la tabla)

---

## 🖱️ Menú Contextual (Click Derecho en fila)

| Opción | Qué hace |
|--------|----------|
| **📝 Ver Texto / HTML Completo** | Abre ventana con 3 pestañas: Resumen, Texto/HTML/JSON, Hex/Binario |
| **🖼️ Ver / Guardar Imagen** | Si el paquete contiene imagen (JPEG, PNG, GIF, WebP, BMP...) → guarda y abre con visor de Windows |
| **💾 Guardar Payload Crudo (.bin)** | Guarda los bytes exactos del paquete para análisis forense |
| **📋 Copiar IP Origen / Destino** | Copia al portapapeles |
| **✏️ Poner Nombre a IP Origen / Destino** | Acceso rápido a nombrar (igual que botones toolbar) |
| **🔍 Filtrar solo esta IP Origen / Destino** | Filtra la tabla para mostrar solo paquetes de esa IP |
| **🔄 Quitar filtros IP** | Limpia filtros IP activos |

---

## 📊 Pestañas de Estadísticas (Panel Derecho)

| Pestaña | Qué muestra |
|---------|-------------|
| **📊 Categorías** | Conteo de paquetes por categoría (Imagen: 142, DNS: 89, etc.) |
| **🗣 Top IPs** | IPs que más paquetes envían/reciben + nombre personalizado |
| **🌐 DNS** | Dominios consultados, tipo de registro (A, AAAA, MX, TXT...), frecuencia |
| **💬 Apps** | Aplicaciones detectadas por dominio (WhatsApp: 45, Telegram: 12, etc.) |
| **🔌 Puertos** | Puertos más usados (443, 53, 80, 5222, etc.) |

---

## 🔍 Casos de Uso Comunes

### 1. "Quiero ver qué imágenes pasan por mi red"
1. Inicia captura
2. En filtros categoría → 🔍 **Solo Archivos** (o marca solo ☑️ Imagen)
3. Cuando veas fila con categoría **Imagen** → click derecho → **🖼️ Ver / Guardar Imagen**

### 2. "Quiero identificar qué dispositivo es cada IP"
1. Mira pestaña **🗣 Top IPs** (las que más tráfico generan)
2. Click derecho en fila → **✏️ Poner Nombre a IP Origen**
3. Escribe nombre descriptivo: "iPhone María", "SmartTV Sala", "PC Trabajo"
4. Ahora toda la tabla muestra nombres en vez de IPs

### 3. "Sospecho tráfico raro — quiero exportar para analizar"
1. Detén captura (⏹)
2. **💾 Exportar CSV** → guárdalo
3. Ábrelo en Excel / Wireshark / Python pandas

### 4. "Quiero ver si hay WhatsApp/Telegram en la red"
1. Pestaña **💬 Apps** → verás lista de apps detectadas + conteo
2. Filtro categoría → 💬 **Solo Mensajería**
3. Verás solo tráfico de mensajería (aunque **el contenido está cifrado por TLS**)

> ⚠️ **Importante sobre WhatsApp/Telegram/Discord**:  
> El sniffer detecta **las conexiones** (dominios, IPs, puertos) pero **NO puede ver el contenido de los mensajes** porque usan HTTPS/TLS 1.3 cifrado de extremo a extremo. Verás: "App: WhatsApp", "Categoría: Mensajería", "Proto: TCP", "Puerto: 443" — pero no el texto ni las fotos.

---

## ⌨️ Atajos Rápidos

| Acción | Tecla / Ratón |
|--------|---------------|
| Ver detalle paquete | **Doble clic** en fila |
| Menú contextual | **Click derecho** en fila |
| Scroll tabla | Rueda ratón / barra lateral |
| Cambiar tema | Botón 🎨 en toolbar |
| Filtrar categoría | Checkbox panel izquierdo (instantáneo) |

---

## 🆘 Solución de Problemas

| Problema | Causa | Solución |
|----------|-------|----------|
| "No captura nada" | Sin Admin / Npcap mal instalado | Usa `run_sniffer_admin.bat` → verifica Npcap en registro |
| "Error permisos" | No eres Admin | El .bat auto-eleva; si falla: clic derecho → "Ejecutar como administrador" |
| "Ventana no abre" | Antivirus bloqueó .exe | Añade excepción en Defender / tu AV para `ProSniffer_v2.1.0.exe` |
| "No ve nombres" | Nombres no guardados | Usa botones 🖥️ → nombres se guardan en `%USERPROFILE%\.sniffer_custom_names.json` |
| "WhatsApp no aparece" | Tráfico cifrado / puerto 443 genérico | Verifica pestaña 💬 Apps; si hay conexiones a `*.whatsapp.net` se detecta |

---

## 📁 Archivos Generados

| Archivo | Ubicación | Qué contiene |
|---------|-----------|--------------|
| Nombres personalizados | `%USERPROFILE%\.sniffer_custom_names.json` | `{"192.168.1.45": "Tablet Juan", ...}` |
| Backups de versión | `sniffer_versions/sniffer_vX.Y.Z_fecha.py` | Historial de código (solo si usas 📦 Versionar) |
| Exportaciones CSV | Donde elijas al guardar | Tabla completa para análisis externo |

---

## ⚖️ Uso Legal y Ético

> **Este software es para:**
> - ✅ Auditoría de **tu propia red** (casa, lab, empresa con autorización)
> - ✅ Diagnóstico de problemas de red
> - ✅ Análisis de seguridad **autorizado** (pentesting con scope firmado)
> - ✅ Educación / aprendizaje de protocolos de red

> **NO usar para:**
> - ❌ Interceptar tráfico de redes ajenas sin permiso
> - ❌ Espiar dispositivos de otros usuarios
> - ❌ Exfiltración de datos
> - ❌ Cualquier actividad ilegal en tu jurisdicción

> **Responsabilidad**: El usuario es responsable del uso que haga de esta herramienta.

---

## 📞 Soporte / Versiones

- **Versión actual**: 2.1.0 (2026-11-28)
- **Autor**: Ricardo Rodriguez Fuentes
- **Changelog**: Ver botón ℹ️ Acerca de → o archivo `sniffer_pro.py` cabecera

---

*Fin del Manual de Usuario*