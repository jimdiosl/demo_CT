#!/usr/bin/env python
"""
Script para importar nuevas flags desde PLANTILLA_FLAGS.md a la base de datos.

Uso:
    python import_flags.py

El script:
1. Lee PLANTILLA_FLAGS.md
2. Extrae cada flag
3. Inserta o actualiza en la base de datos
4. Verifica que todo esté correcto
"""

from app.app import app
import re

def parse_flags_from_markdown(filename):
    """Parse flags from markdown file"""
    with open(filename, 'r', encoding='utf-8') as f:
        content = f.read()

    # Split by FLAG sections (## FLAG N)
    flag_sections = re.split(r'## FLAG \d+\n', content)[1:]  # Skip header

    flags = []
    for section in flag_sections:
        # Skip EJEMPLO COMPLETO and INSTRUCCIONES sections
        if 'EJEMPLO COMPLETO' in section or 'INSTRUCCIONES' in section:
            continue

        # Extract fields using regex
        flag_data = {}

        patterns = {
            'title': r'\*\*Título:\*\*\s*\[?([^\]]+)\]?',
            'code': r'\*\*Código:\*\*\s*\[?([^\]]+)\]?',
            'category': r'\*\*Categoría:\*\*\s*\[?([^\]]+)\]?',
            'difficulty': r'\*\*Dificultad:\*\*\s*\[?([^\]]+)\]?',
            'points': r'\*\*Puntos:\*\*\s*\[?(\d+)\]?',
            'summary': r'\*\*Resumen:\*\*\s*\[?([^\]]+)\]?',
            'objective': r'\*\*Objetivo:\*\*\s*(.+?)(?=\n\n|\*\*)',
            'content': r'\*\*Contenido:\*\*\s*(.+?)(?=\n\n|\*\*)',
            'hint': r'\*\*Pista:\*\*\s*(.+?)(?=\n\n|\*\*)',
            'flag': r'\*\*Flag:\*\*\s*\[?([^\]]+)\]?',
            'solution': r'\*\*Solución:\*\*\s*(.+?)(?=\n\n|\*\*)',
            'download_file': r'\*\*Archivo para descargar',
        }

        for key, pattern in patterns.items():
            match = re.search(pattern, section, re.DOTALL)
            if match:
                value = match.group(1).strip() if key != 'download_file' else 'NONE'
                # Clean up extra brackets and whitespace
                if key == 'points':
                    value = int(value)
                flag_data[key] = value

        if flag_data and 'title' in flag_data:
            # Skip if title contains placeholder patterns
            if '[' in flag_data['title'] or flag_data['title'].startswith('...'):
                continue
            # Skip if code is a template instruction
            if 'code' in flag_data and ('ej:' in flag_data['code'] or flag_data['code'].startswith('[')):
                continue
            flags.append(flag_data)

    return flags

def insert_flags_to_db(flags):
    """Insert or update flags in database"""
    with app.app_context():
        from app.app import get_db

        db = get_db()

        print(f"Importando {len(flags)} flags...\n")
        print("="*70)

        for idx, flag_data in enumerate(flags, 1):
            # Verify required fields
            required = ['title', 'code', 'category', 'difficulty', 'points', 'objective', 'content', 'hint', 'flag', 'solution']
            if not all(field in flag_data for field in required):
                print(f"SKIP: Flag {idx} - campos faltantes")
                continue

            # Check if flag already exists by code
            existing = db.execute(
                'SELECT id FROM challenges WHERE code = ?',
                (flag_data['code'],)
            ).fetchone()

            # Create slug from title
            slug = flag_data['title'].lower().replace(' ', '-')
            slug = re.sub(r'[^a-z0-9-]', '', slug)

            try:
                if existing:
                    # Update existing
                    db.execute('''
                        UPDATE challenges SET
                            title = ?, category = ?, difficulty = ?, points = ?,
                            summary = ?, objective = ?, content = ?,
                            hint = ?, flag = ?, solution = ?, download_file = ?
                        WHERE code = ?
                    ''', (
                        flag_data['title'],
                        flag_data['category'],
                        flag_data['difficulty'],
                        flag_data['points'],
                        flag_data.get('summary', ''),
                        flag_data['objective'],
                        flag_data['content'],
                        flag_data['hint'],
                        flag_data['flag'],
                        flag_data['solution'],
                        flag_data.get('download_file', 'NONE'),
                        flag_data['code']
                    ))
                    status = "ACTUALIZADO"
                else:
                    # Insert new
                    db.execute('''
                        INSERT INTO challenges
                        (code, slug, title, category, difficulty, points, summary, objective, content, hint, flag, solution, download_file)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    ''', (
                        flag_data['code'],
                        slug,
                        flag_data['title'],
                        flag_data['category'],
                        flag_data['difficulty'],
                        flag_data['points'],
                        flag_data.get('summary', ''),
                        flag_data['objective'],
                        flag_data['content'],
                        flag_data['hint'],
                        flag_data['flag'],
                        flag_data['solution'],
                        flag_data.get('download_file', 'NONE')
                    ))
                    status = "INSERTADO"

                db.commit()
                print(f"{idx}. [{status}] {flag_data['code']:15} | {flag_data['title']:30} | {flag_data['points']} pts")

            except Exception as e:
                print(f"{idx}. [ERROR] {flag_data['code']}: {str(e)}")

        print("="*70)

        # Summary
        total = db.execute('SELECT COUNT(*) cnt FROM challenges').fetchone()['cnt']
        print(f"\nTotal flags en BD: {total}")
        print("[OK] Importación completada")

if __name__ == '__main__':
    try:
        flags = parse_flags_from_markdown('PLANTILLA_FLAGS.md')
        if flags:
            insert_flags_to_db(flags)
        else:
            print("No se encontraron flags para importar")
    except FileNotFoundError:
        print("Error: PLANTILLA_FLAGS.md no encontrado")
    except Exception as e:
        print(f"Error: {str(e)}")
