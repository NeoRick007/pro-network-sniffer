# Guía de Contribución — Pro Network Sniffer

¡Gracias por querer contribuir! 🎉

## 🐛 Reportar Bugs

Antes de abrir un issue, busca si ya existe. Si no, crea uno con:

1. **Versión** (ej: v2.1.0 o commit hash)
2. **OS** (Windows 10/11, build)
3. **Pasos para reproducir**
4. **Comportamiento esperado vs real**
5. **Logs/capturas** si aplican

## 💡 Sugerir Features

Abre un **Issue** con la etiqueta `enhancement` o usa **Discussions** para ideas más abiertas.

## 🔧 Desarrollo Local

```bash
# Clonar
git clone https://github.com/NeoRick007/pro-network-sniffer.git
cd pro-network-sniffer

# Ejecutar desde fuente
python sniffer_pro.py

# Verificar sintaxis
python -m py_compile sniffer_pro.py
```

## 📝 Pull Requests

1. Fork del repo
2. Crea rama: `git checkout -b feature/mi-mejora`
3. Haz commits claros y atómicos
4. Push y abre PR

**Estilo de código:**
- Python 3.8+
- Type hints donde sea útil
- Comentarios en español
- Sin warnings de linter

## 🧪 Testing

- Prueba en tu red real (con permiso)
- Verifica que no rompe captura/clasificación existente
- Reporta tu entorno (OS, Npcap version, tipo de red)

## 📋 Checklist antes de PR

- [ ] Código funciona sin errores
- [ ] No rompe features existentes
- [ ] Commits con mensajes claros
- [ ] Actualiza docs si cambia la UI/CLI

## 🤝 Código de Conducta

- Respeto mutuo
- Críticas constructivas
- Enfoque en mejorar la herramienta
- Uso ético y legal (ver README ⚖️)

---

**¿Dudas?** Abre un [Discussion](https://github.com/NeoRick007/pro-network-sniffer/discussions) o un Issue.