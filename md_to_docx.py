#!/usr/bin/env python3
"""
Convert Markdown files to Word (.docx) preserving formatting.
Requires: pip install python-docx markdown
"""

import re
import sys
from pathlib import Path
from docx import Document
from docx.shared import Pt, Inches, RGBColor, Cm
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.style import WD_STYLE_TYPE
from docx.oxml.ns import qn
import markdown

# ============================================================
# CONFIGURACIÓN DE ESTILOS
# ============================================================

STYLES = {
    'heading1': {'size': Pt(24), 'bold': True, 'color': RGBColor(0x1A, 0x1A, 0x2E), 'space_after': Pt(12), 'space_before': Pt(18)},
    'heading2': {'size': Pt(18), 'bold': True, 'color': RGBColor(0x2C, 0x3E, 0x50), 'space_after': Pt(10), 'space_before': Pt(14)},
    'heading3': {'size': Pt(14), 'bold': True, 'color': RGBColor(0x34, 0x49, 0x5E), 'space_after': Pt(8), 'space_before': Pt(12)},
    'heading4': {'size': Pt(12), 'bold': True, 'color': RGBColor(0x34, 0x49, 0x5E), 'space_after': Pt(6), 'space_before': Pt(10)},
    'normal': {'size': Pt(11), 'font': 'Calibri', 'space_after': Pt(6), 'line_spacing': 1.15},
    'code': {'size': Pt(9.5), 'font': 'Consolas', 'color': RGBColor(0xC7, 0x25, 0x4E), 'bg_color': RGBColor(0xF4, 0xF4, 0xF4)},
    'code_block': {'size': Pt(9.5), 'font': 'Consolas', 'color': RGBColor(0x2D, 0x2D, 0x2D), 'bg_color': RGBColor(0xF8, 0xF8, 0xF8)},
    'table_header': {'size': Pt(10), 'bold': True, 'color': RGBColor(0xFF, 0xFF, 0xFF), 'bg_color': RGBColor(0x2C, 0x3E, 0x50)},
    'table_cell': {'size': Pt(10), 'font': 'Calibri'},
    'blockquote': {'size': Pt(10.5), 'italic': True, 'color': RGBColor(0x7F, 0x8C, 0x8D), 'left_indent': Cm(1)},
    'list_bullet': {'size': Pt(11), 'left_indent': Cm(1), 'space_after': Pt(3)},
    'list_number': {'size': Pt(11), 'left_indent': Cm(1), 'space_after': Pt(3)},
}

# ============================================================
# CONVERSOR MARKDOWN -> DOCX
# ============================================================

class MarkdownToDocx:
    def __init__(self):
        self.doc = Document()
        self._setup_styles()
        self._setup_page()
        self.in_code_block = False
        self.code_block_lang = None
        self.code_block_lines = []
        self.list_level = 0
        self.list_type = None  # 'bullet' or 'number'
        self.table_rows = []
        self.in_table = False

    def _setup_page(self):
        """Configurar márgenes de página"""
        for section in self.doc.sections:
            section.top_margin = Cm(2.54)
            section.bottom_margin = Cm(2.54)
            section.left_margin = Cm(2.54)
            section.right_margin = Cm(2.54)

    def _setup_styles(self):
        """Crear/actualizar estilos personalizados"""
        style = self.doc.styles['Normal']
        font = style.font
        font.name = STYLES['normal']['font']
        font.size = STYLES['normal']['size']
        pf = style.paragraph_format
        pf.space_after = STYLES['normal']['space_after']
        pf.line_spacing = STYLES['normal']['line_spacing']

        # Estilos para headings
        for level in range(1, 5):
            h_style = self.doc.styles[f'Heading {level}']
            key = f'heading{level}'
            if key in STYLES:
                h_style.font.size = STYLES[key]['size']
                h_style.font.bold = STYLES[key]['bold']
                h_style.font.color.rgb = STYLES[key]['color']
                h_style.paragraph_format.space_after = STYLES[key]['space_after']
                h_style.paragraph_format.space_before = STYLES[key]['space_before']

        # Estilo para código inline
        try:
            code_style = self.doc.styles['Code']
        except KeyError:
            code_style = self.doc.styles.add_style('Code', WD_STYLE_TYPE.CHARACTER)
        code_style.font.name = STYLES['code']['font']
        code_style.font.size = STYLES['code']['size']
        code_style.font.color.rgb = STYLES['code']['color']

        # Estilo para bloques de código
        try:
            cb_style = self.doc.styles['CodeBlock']
        except KeyError:
            cb_style = self.doc.styles.add_style('CodeBlock', WD_STYLE_TYPE.PARAGRAPH)
        cb_style.font.name = STYLES['code_block']['font']
        cb_style.font.size = STYLES['code_block']['size']
        cb_style.font.color.rgb = STYLES['code_block']['color']
        cb_style.paragraph_format.space_after = Pt(6)
        cb_style.paragraph_format.space_before = Pt(6)
        cb_style.paragraph_format.left_indent = Cm(1)

    def _add_code_block(self):
        """Añadir bloque de código acumulado"""
        if not self.code_block_lines:
            return
        code_text = '\n'.join(self.code_block_lines)
        p = self.doc.add_paragraph(code_text, style='CodeBlock')
        # Fondo gris para el párrafo (aproximado)
        shading = p._element.get_or_add_pPr().makeelement(qn('w:shd'), {
            qn('w:fill'): 'F8F8F8',
            qn('w:val'): 'clear'
        })
        self.code_block_lines = []
        self.in_code_block = False
        self.code_block_lang = None

    def _process_inline(self, text, paragraph):
        """Procesar formato inline: **bold**, *italic*, `code`, [links]"""
        # Patrones en orden de prioridad
        patterns = [
            (r'`([^`]+)`', 'code'),           # `code`
            (r'\*\*([^*]+)\*\*', 'bold'),     # **bold**
            (r'\*([^*]+)\*', 'italic'),       # *italic*
            (r'\[([^\]]+)\]\([^)]+\)', 'link'), # [link](url)
        ]

        # Split by patterns while keeping delimiters
        segments = [(text, 'normal')]
        for pattern, fmt in patterns:
            new_segments = []
            for seg_text, seg_fmt in segments:
                if seg_fmt != 'normal':
                    new_segments.append((seg_text, seg_fmt))
                    continue
                parts = re.split(f'({pattern})', seg_text)
                for part in parts:
                    if not part:
                        continue
                    m = re.match(pattern, part)
                    if m:
                        new_segments.append((m.group(1), fmt))
                    else:
                        new_segments.append((part, 'normal'))
            segments = new_segments

        # Aplicar formato
        for seg_text, seg_fmt in segments:
            run = paragraph.add_run(seg_text)
            if seg_fmt == 'bold':
                run.bold = True
            elif seg_fmt == 'italic':
                run.italic = True
            elif seg_fmt == 'code':
                run.font.name = STYLES['code']['font']
                run.font.size = STYLES['code']['size']
                run.font.color.rgb = STYLES['code']['color']
            elif seg_fmt == 'link':
                run.font.color.rgb = RGBColor(0x00, 0x7A, 0xCC)
                run.underline = True

    def _add_heading(self, line):
        level = len(line) - len(line.lstrip('#'))
        text = line.lstrip('# ').strip()
        self.doc.add_heading(text, level=min(level, 4))

    def _add_paragraph(self, line):
        if not line.strip():
            return
        p = self.doc.add_paragraph()
        self._process_inline(line, p)

    def _add_blockquote(self, line):
        text = line.lstrip('> ').strip()
        p = self.doc.add_paragraph()
        p.paragraph_format.left_indent = STYLES['blockquote']['left_indent']
        run = p.add_run(text)
        run.italic = STYLES['blockquote']['italic']
        run.font.size = STYLES['blockquote']['size']
        run.font.color.rgb = STYLES['blockquote']['color']

    def _add_list_item(self, line, list_type):
        # Detectar nivel de indentación
        indent_match = re.match(r'^(\s*)', line)
        indent = len(indent_match.group(1)) if indent_match else 0
        level = indent // 2  # 2 espacios = 1 nivel

        text = line.lstrip(' -1234567890.').strip()

        p = self.doc.add_paragraph(style='List Bullet' if list_type == 'bullet' else 'List Number')
        p.paragraph_format.left_indent = Cm(1 + level * 0.5)
        p.paragraph_format.space_after = Pt(3)
        self._process_inline(text, p)

    def _add_table_row(self, line):
        """Parsear fila de tabla markdown: | col1 | col2 | col3 |"""
        cells = [c.strip() for c in line.split('|')[1:-1]]  # Ignorar vacíos al inicio/final
        self.table_rows.append(cells)

    def _flush_table(self):
        if not self.table_rows:
            return
        # Crear tabla
        num_cols = len(self.table_rows[0])
        table = self.doc.add_table(rows=len(self.table_rows), cols=num_cols)
        table.style = 'Table Grid'

        for i, row_data in enumerate(self.table_rows):
            for j, cell_text in enumerate(row_data):
                cell = table.cell(i, j)
                # Limpiar párrafos existentes
                for p in cell.paragraphs:
                    p.clear()
                p = cell.paragraphs[0]
                if i == 0:  # Header
                    run = p.add_run(cell_text)
                    run.bold = True
                    run.font.size = STYLES['table_header']['size']
                    run.font.color.rgb = STYLES['table_header']['color']
                    # Fondo header
                    shading = cell._element.get_or_add_tcPr().makeelement(qn('w:shd'), {
                        qn('w:fill'): '2C3E50',
                        qn('w:val'): 'clear'
                    })
                else:
                    run = p.add_run(cell_text)
                    run.font.size = STYLES['table_cell']['size']
                p.paragraph_format.space_after = Pt(2)
                p.paragraph_format.space_before = Pt(2)
        self.table_rows = []
        self.in_table = False

    def _add_horizontal_rule(self):
        p = self.doc.add_paragraph()
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(6)
        run = p.add_run('─' * 60)
        run.font.color.rgb = RGBColor(0xBD, 0xC3, 0xC7)
        run.font.size = Pt(8)

    def convert(self, md_text):
        """Convertir texto markdown completo"""
        lines = md_text.split('\n')
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip()

            # Bloque de código ```
            if stripped.startswith('```'):
                if not self.in_code_block:
                    self.in_code_block = True
                    self.code_block_lang = stripped[3:].strip()
                else:
                    self._add_code_block()
                i += 1
                continue

            if self.in_code_block:
                self.code_block_lines.append(line)
                i += 1
                continue

            # Tabla
            if stripped.startswith('|') and '|' in stripped[1:]:
                if not self.in_table:
                    self.in_table = True
                self._add_table_row(stripped)
                i += 1
                # Verificar si siguiente línea es separador de tabla (|---|---|)
                if i < len(lines) and re.match(r'^\s*\|[\s\-\:]+\|\s*$', lines[i]):
                    i += 1  # Saltar separador
                continue
            elif self.in_table:
                self._flush_table()

            # Horizontal rule
            if re.match(r'^[\-\*\_]{3,}\s*$', stripped):
                self._add_horizontal_rule()
                i += 1
                continue

            # Headings
            if stripped.startswith('#'):
                self._add_heading(stripped)
                i += 1
                continue

            # Blockquote
            if stripped.startswith('>'):
                self._add_blockquote(stripped)
                i += 1
                continue

            # Lista con viñetas
            if re.match(r'^[\s]*[\-\*\+]\s+', line):
                self._add_list_item(line, 'bullet')
                i += 1
                continue

            # Lista numerada
            if re.match(r'^[\s]*\d+\.\s+', line):
                self._add_list_item(line, 'number')
                i += 1
                continue

            # Párrafo normal
            if stripped:
                self._add_paragraph(line)
            i += 1

        # Flush pendientes
        if self.in_code_block:
            self._add_code_block()
        if self.in_table:
            self._flush_table()

        return self.doc

    def save(self, path):
        self.doc.save(path)


# ============================================================
# MAIN
# ============================================================

def convert_file(input_path, output_path=None):
    """Convertir un archivo .md a .docx"""
    input_path = Path(input_path)
    if not input_path.exists():
        print(f"❌ No existe: {input_path}")
        return False

    if output_path is None:
        output_path = input_path.with_suffix('.docx')
    else:
        output_path = Path(output_path)

    print(f"📄 Convirtiendo: {input_path.name} → {output_path.name}")

    with open(input_path, 'r', encoding='utf-8') as f:
        md_text = f.read()

    converter = MarkdownToDocx()
    doc = converter.convert(md_text)
    converter.save(output_path)

    print(f"✅ Guardado: {output_path}")
    return True


if __name__ == '__main__':
    # Convertir ambos manuales
    base = Path(__file__).parent
    files = [
        'MANUAL_USUARIO.md',
        'MANUAL_TECNICO.md',
    ]

    for f in files:
        convert_file(base / f)

    print("\n🎉 Conversión completada.")