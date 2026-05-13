from __future__ import annotations

import csv
import hmac
import json
import os
import re
import sqlite3
import time
from datetime import datetime
from functools import wraps
from io import StringIO
from pathlib import Path
from typing import Callable
from urllib.parse import unquote
from zoneinfo import ZoneInfo

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
    send_file,
)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = Path(os.getenv('CTF_DB_PATH', BASE_DIR / 'data' / 'ctf.db'))
SECRET_KEY = os.getenv('SECRET_KEY', 'change-this-secret')
FLAG_FILE = Path(os.getenv('CTF_FLAGS_FILE', BASE_DIR / 'private' / 'flags.json'))
EVENT_TZ = os.getenv('EVENT_TZ', 'America/Lima')

app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY

TRUTHY = {'1', 'true', 'yes', 'y', 'on'}

EVENT_INFO = {
    'title': 'CTF Futuro Hacker',
    'conference': 'Ekoparty',
    'city': 'Lima',
    'date': os.getenv('EVENT_DATE_LABEL', '16 de mayo'),
    'time': os.getenv('EVENT_TIME_LABEL', 'De 8:30 a 13:00 horas'),
    'location': os.getenv('EVENT_LOCATION', 'ULima, Auditorio O'),
    'max_flags': 15,
}

# Las flags NO viven en app.py. Se cargan desde variables de entorno o desde CTF_FLAGS_FILE.
# Cada reto solo conserva metadatos, solución pedagógica y el path del laboratorio.
CHALLENGES = [
    {
        'slug': 'bruteforce', 'code': 'F01', 'title': 'BruteForce', 'category': 'Explotación', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Encuentra un PIN correcto probando un espacio pequeño de combinaciones.',
        'objective': 'Descubrir el PIN de acceso en el laboratorio y canjear la flag generada por el sistema.',
        'content': 'El sistema valida un PIN numérico de 4 dígitos. El laboratorio permite probar combinaciones desde el navegador.',
        'hint': 'Empieza por patrones comunes de CTF antes de probar todo el rango.', 'hint_cost': 20,
        'solution': 'El PIN pedagógico del laboratorio es 1337; al validarlo se revela la flag privada configurada para F01.',
        'lab_path': '/lab/bruteforce', 'download_file': 'NONE'
    },
    {
        'slug': 'reverse-shell-url', 'code': 'F02', 'title': 'Reverse Shell (URL)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Analiza parámetros codificados y encuentra el payload correcto.',
        'objective': 'Decodificar un parámetro URL y reconocer el comando real solicitado.',
        'content': 'Se captura una petición con un parámetro codificado. El laboratorio permite decodificarlo y validar tu interpretación.',
        'hint': 'Decodifica la URL antes de interpretar el contenido.', 'hint_cost': 20,
        'solution': 'El parámetro codificado representa una sustitución de comando que intenta leer /flag.txt.',
        'lab_path': '/lab/reverse-shell-url', 'download_file': 'NONE'
    },
    {
        'slug': 'crypto-stego', 'code': 'F03', 'title': 'Cripto - Esteganografía', 'category': 'Criptografía', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Extrae un mensaje oculto a partir de texto aparentemente normal.',
        'objective': 'Detectar la cadena escondida en el laboratorio.',
        'content': 'El mensaje contiene caracteres que no aportan a la solución. Debes identificar cuáles importan.',
        'hint': 'Observa las mayúsculas.', 'hint_cost': 20,
        'solution': 'Tomar solo las mayúsculas produce la palabra clave esperada; el laboratorio revela la flag privada al validarla.',
        'lab_path': '/lab/crypto-stego', 'download_file': 'NONE'
    },
    {
        'slug': 'osint', 'code': 'F04', 'title': 'OSINT', 'category': 'Forense / OSINT', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Usa información abierta del reto para inferir la respuesta correcta.',
        'objective': 'Encontrar el alias central mostrado en el laboratorio.',
        'content': 'El reto simula una pista pública. No requiere búsquedas externas.',
        'hint': 'No busques más allá del texto visible.', 'hint_cost': 20,
        'solution': 'El alias central aparece explícitamente en el texto del laboratorio.',
        'lab_path': '/lab/osint', 'download_file': 'NONE'
    },
    {
        'slug': 'insecure-login', 'code': 'F05', 'title': 'Web (Insecure Login)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Identifica una validación insegura en un flujo de autenticación.',
        'objective': 'Superar el login de demostración del laboratorio.',
        'content': 'El laboratorio simula un login débil con credenciales hardcodeadas para enseñar por qué no deben existir validaciones inseguras.',
        'hint': 'Revisa las credenciales débiles típicas en laboratorios introductorios.', 'hint_cost': 20,
        'solution': 'Ingresar con las credenciales débiles del laboratorio permite obtener la flag privada configurada para F05.',
        'lab_path': '/lab/insecure-login', 'download_file': 'NONE'
    },
    {
        'slug': 'xss-reflected', 'code': 'F06', 'title': 'XSS (Reflejado)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Reconoce un vector de Cross-Site Scripting reflejado.',
        'objective': 'Ejecutar un payload mínimo de XSS reflejado en el laboratorio.',
        'content': 'El laboratorio refleja el parámetro q sin sanitización intencional para fines académicos.',
        'hint': 'Piensa en una etiqueta script básica con alert(1).', 'hint_cost': 20,
        'solution': 'Un payload representativo es una etiqueta script que dispara alert(1).',
        'lab_path': '/lab/xss', 'download_file': 'NONE'
    },
    {
        'slug': 'sql-injection', 'code': 'F07', 'title': 'SQL Injection', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Encuentra una inyección para omitir autenticación.',
        'objective': 'Construir un payload que convierta la condición SQL en verdadera.',
        'content': "El laboratorio usa una consulta vulnerable de autenticación sobre una base de datos efímera.",
        'hint': "Prueba un payload corto en el campo password que cierre la comilla y fuerce una condición verdadera.", 'hint_cost': 30,
        'solution': "Un payload clásico de autenticación SQLi usa OR y una comparación verdadera, seguido de comentario.",
        'lab_path': '/lab/sqli', 'download_file': 'NONE'
    },
    {
        'slug': 'race-condition', 'code': 'F08', 'title': 'Race Condition', 'category': 'Explotación', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Comprende cómo dos acciones simultáneas pueden romper una validación.',
        'objective': 'Identificar el tipo de falla de concurrencia.',
        'content': 'Un endpoint verifica saldo > 0 y luego descuenta en pasos separados. Dos solicitudes simultáneas permiten doble canje.',
        'hint': 'Piensa en TOCTOU.', 'hint_cost': 30,
        'solution': 'Es un caso clásico de Time Of Check To Time Of Use.',
        'lab_path': '/lab/race-condition', 'download_file': 'NONE'
    },
    {
        'slug': 'file-upload-bypass', 'code': 'F09', 'title': 'File Upload (Bypass)', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Evita una restricción débil de extensión.',
        'objective': 'Reconocer un nombre de archivo que pase un filtro ingenuo.',
        'content': 'El filtro solo bloquea archivos que terminan exactamente en una extensión peligrosa. El laboratorio valida tu bypass.',
        'hint': 'Añade una extensión permitida después de la peligrosa.', 'hint_cost': 30,
        'solution': 'Un ejemplo común es usar doble extensión cuando el servidor valida mal el nombre.',
        'lab_path': '/lab/file-upload-bypass', 'download_file': 'NONE'
    },
    {
        'slug': 'idor', 'code': 'F10', 'title': 'IDOR', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Detecta un acceso directo inseguro a objetos.',
        'objective': 'Modificar un identificador predecible y observar datos de otro usuario.',
        'content': 'El laboratorio muestra una factura propia y permite cambiar el identificador desde la URL.',
        'hint': 'La vulnerabilidad está en el control de autorización, no en la autenticación.', 'hint_cost': 30,
        'solution': 'Cambiar un identificador predecible sin control de acceso produce un IDOR.',
        'lab_path': '/lab/idor', 'download_file': 'NONE'
    },
    {
        'slug': 'csrf', 'code': 'F11', 'title': 'CSRF', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Reconoce un formulario que cambia estado sin protección.',
        'objective': 'Identificar el control ausente en un formulario de cambio de datos.',
        'content': 'El formulario acepta POST autenticado desde otro sitio y no usa protección específica.',
        'hint': 'Falta un mecanismo anti-CSRF.', 'hint_cost': 30,
        'solution': 'La mitigación clave es un token CSRF vinculado a la sesión.',
        'lab_path': '/lab/csrf', 'download_file': 'NONE'
    },
    {
        'slug': 'command-injection', 'code': 'F12', 'title': 'Command Injection', 'category': 'Explotación', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Inyecta un comando adicional en una utilidad de red vulnerable.',
        'objective': 'Construir un payload de demostración para leer un archivo simulado.',
        'content': 'El laboratorio simula de forma segura un backend que concatena un parámetro host en un comando de ping.',
        'hint': 'Usa un separador de comandos como ; o &&.', 'hint_cost': 40,
        'solution': 'Concatenar un segundo comando que lea /flag.txt demuestra el impacto.',
        'lab_path': '/lab/command', 'download_file': 'NONE'
    },
    {
        'slug': 'ssrf', 'code': 'F13', 'title': 'SSRF', 'category': 'Web', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Haz que el servidor consulte un recurso interno.',
        'objective': 'Detectar el destino típico de metadatos cloud.',
        'content': 'El laboratorio simula un cliente de URL remota y pide identificar la dirección sensible.',
        'hint': 'Piensa en metadatos cloud.', 'hint_cost': 40,
        'solution': 'El SSRF suele apuntar a una IP link-local usada para metadatos internos.',
        'lab_path': '/lab/ssrf', 'download_file': 'NONE'
    },
    {
        'slug': 'logic-2fa-bypass', 'code': 'F14', 'title': 'Logic Flaw (2FA Bypass)', 'category': 'Lógica', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Comprende un fallo de flujo que permite saltarse el segundo factor.',
        'objective': 'Identificar el error de diseño en un flujo 2FA.',
        'content': 'El servidor marca la sesión como autenticada antes de validar el segundo factor.',
        'hint': 'El problema es de orden en el flujo.', 'hint_cost': 40,
        'solution': 'Nunca debe marcarse la sesión como autenticada antes de completar el segundo factor.',
        'lab_path': '/lab/logic-2fa-bypass', 'download_file': 'NONE'
    },
    {
        'slug': 'jwt-none', 'code': 'F15', 'title': 'JWT (None Algorithm)', 'category': 'Criptografía', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Identifica una configuración JWT insegura.',
        'objective': 'Detectar un algoritmo JWT inválido en el laboratorio.',
        'content': 'El verificador acepta tokens con un algoritmo no seguro.',
        'hint': 'Nunca debe permitirse ese valor en producción.', 'hint_cost': 40,
        'solution': 'Aceptar el algoritmo none permite falsificar tokens sin firma.',
        'lab_path': '/lab/jwt-none', 'download_file': 'NONE'
    },
]

CHALLENGE_BY_SLUG = {c['slug']: c for c in CHALLENGES}
CODE_BY_SLUG = {c['slug']: c['code'] for c in CHALLENGES}


def normalize_key(value: str) -> str:
    return re.sub(r'[^A-Z0-9]+', '_', value.upper()).strip('_')


def expected_env_names(challenge: dict) -> list[str]:
    code = normalize_key(challenge['code'])
    slug = normalize_key(challenge['slug'])
    return [f'CTF_FLAG_{code}', f'CTF_FLAG_{slug}']


def validate_flag_format(slug: str, value: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(r'flag\{[^\s{}]{4,120}\}', value.strip()):
        raise RuntimeError(f'Flag inválida para {slug}. Use el formato flag{{valor_sin_espacios}}.')
    return value.strip()


def load_flags() -> dict[str, str]:
    """Carga flags privadas desde variables de entorno o archivo JSON privado.

    Formatos válidos de archivo:
    {
      "bruteforce": "flag{...}",
      "F01": "flag{...}",
      "CTF_FLAG_F01": "flag{...}"
    }
    """
    file_flags: dict[str, str] = {}
    if FLAG_FILE.exists():
        with FLAG_FILE.open('r', encoding='utf-8') as fh:
            raw = json.load(fh)
        if not isinstance(raw, dict):
            raise RuntimeError('El archivo de flags debe ser un objeto JSON.')
        file_flags = {str(k): str(v) for k, v in raw.items()}

    flags: dict[str, str] = {}
    missing: list[str] = []
    for ch in CHALLENGES:
        candidates = []
        candidates.extend(os.getenv(name) for name in expected_env_names(ch))
        candidates.append(file_flags.get(ch['slug']))
        candidates.append(file_flags.get(ch['code']))
        for name in expected_env_names(ch):
            candidates.append(file_flags.get(name))
        value = next((v for v in candidates if v), None)
        if value:
            flags[ch['slug']] = validate_flag_format(ch['slug'], value)
        else:
            missing.append(ch['slug'])

    if missing and os.getenv('ALLOW_DEMO_FLAGS', '').lower() in TRUTHY:
        for slug in missing:
            flags[slug] = f"flag{{demo_{slug.replace('-', '_')}}}"
        missing = []

    if missing:
        expected = ', '.join(missing)
        raise RuntimeError(
            f'Faltan flags privadas para: {expected}. Configure CTF_FLAGS_FILE o variables CTF_FLAG_F01...CTF_FLAG_F15.'
        )
    return flags


def get_db() -> sqlite3.Connection:
    if 'db' not in g:
        DB_PATH.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def sqlite_table_columns(cur: sqlite3.Cursor, table: str) -> set[str]:
    return {row[1] for row in cur.execute(f'PRAGMA table_info({table})').fetchall()}


def ensure_column(cur: sqlite3.Cursor, table: str, column: str, ddl: str) -> None:
    if column not in sqlite_table_columns(cur, table):
        cur.execute(f'ALTER TABLE {table} ADD COLUMN {column} {ddl}')


def init_db() -> None:
    """Crea/actualiza la base de datos sin borrar progreso por defecto.

    Use RESET_DB=1 solo cuando quiera reiniciar la competencia.
    """
    flags = load_flags()
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()

    if os.getenv('RESET_DB', '').lower() in TRUTHY:
        cur.executescript(
            '''
            DROP TABLE IF EXISTS hint_purchases;
            DROP TABLE IF EXISTS rate_events;
            DROP TABLE IF EXISTS solves;
            DROP TABLE IF EXISTS challenges;
            DROP TABLE IF EXISTS users;
            '''
        )

    cur.executescript(
        '''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS challenges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            slug TEXT UNIQUE NOT NULL,
            code TEXT NOT NULL,
            title TEXT NOT NULL,
            category TEXT NOT NULL,
            difficulty TEXT NOT NULL,
            points INTEGER NOT NULL,
            summary TEXT NOT NULL,
            objective TEXT NOT NULL,
            content TEXT NOT NULL,
            hint TEXT NOT NULL,
            hint_cost INTEGER NOT NULL DEFAULT 20,
            flag_hash TEXT NOT NULL DEFAULT '',
            solution TEXT NOT NULL,
            lab_path TEXT DEFAULT '',
            download_file TEXT DEFAULT 'NONE'
        );

        CREATE TABLE IF NOT EXISTS solves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            challenge_id INTEGER NOT NULL,
            submitted_flag TEXT NOT NULL,
            is_correct INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(challenge_id) REFERENCES challenges(id)
        );

        CREATE TABLE IF NOT EXISTS hint_purchases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            challenge_id INTEGER NOT NULL,
            hint_number INTEGER NOT NULL DEFAULT 1,
            cost INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id),
            FOREIGN KEY(challenge_id) REFERENCES challenges(id),
            UNIQUE(user_id, challenge_id, hint_number)
        );

        CREATE TABLE IF NOT EXISTS rate_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            action TEXT NOT NULL,
            client_key TEXT NOT NULL,
            created_at REAL NOT NULL
        );
        '''
    )

    ensure_column(cur, 'challenges', 'hint_cost', 'INTEGER NOT NULL DEFAULT 20')
    ensure_column(cur, 'challenges', 'flag_hash', "TEXT NOT NULL DEFAULT ''")
    ensure_column(cur, 'challenges', 'lab_path', "TEXT DEFAULT ''")

    now = datetime.utcnow().isoformat()
    teacher_pass = os.getenv('TEACHER_PASSWORD', 'professor123')
    student1_pass = os.getenv('STUDENT1_PASSWORD', 'student123')
    student2_pass = os.getenv('STUDENT2_PASSWORD', 'student123')

    users = [
        ('teacher', generate_password_hash(teacher_pass), 'teacher', now),
        ('alumno1', generate_password_hash(student1_pass), 'student', now),
        ('alumno2', generate_password_hash(student2_pass), 'student', now),
    ]
    cur.executemany(
        '''
        INSERT INTO users (username, password_hash, role, created_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(username) DO UPDATE SET
            password_hash = excluded.password_hash,
            role = excluded.role
        ''',
        users,
    )

    challenge_columns = sqlite_table_columns(cur, 'challenges')
    base_cols = [
        'slug', 'code', 'title', 'category', 'difficulty', 'points', 'summary', 'objective', 'content',
        'hint', 'hint_cost', 'flag_hash', 'solution', 'lab_path', 'download_file'
    ]
    insert_cols = base_cols.copy()
    if 'flag' in challenge_columns:
        # Compatibilidad con bases antiguas que aún tienen columna flag NOT NULL.
        insert_cols.append('flag')

    rows = []
    for ch in CHALLENGES:
        row = {k: ch.get(k, '') for k in base_cols}
        row['flag_hash'] = generate_password_hash(flags[ch['slug']])
        row['download_file'] = ch.get('download_file', 'NONE')
        if 'flag' in challenge_columns:
            row['flag'] = '[private]'
        rows.append(row)

    placeholders = ', '.join(f':{c}' for c in insert_cols)
    update_cols = [c for c in insert_cols if c not in {'slug', 'flag'}]
    update_set = ',\n            '.join(f'{c} = excluded.{c}' for c in update_cols)
    cur.executemany(
        f'''
        INSERT INTO challenges ({', '.join(insert_cols)})
        VALUES ({placeholders})
        ON CONFLICT(slug) DO UPDATE SET
            {update_set}
        ''',
        rows,
    )

    # Mantiene solo el primer solve correcto por usuario/reto, para evitar doble puntaje.
    cur.execute(
        '''
        DELETE FROM solves
        WHERE is_correct = 1
          AND id NOT IN (
              SELECT MIN(id)
              FROM solves
              WHERE is_correct = 1
              GROUP BY user_id, challenge_id
          )
        '''
    )
    cur.execute(
        '''
        CREATE UNIQUE INDEX IF NOT EXISTS idx_solves_unique_correct
        ON solves(user_id, challenge_id)
        WHERE is_correct = 1
        '''
    )
    cur.execute('CREATE INDEX IF NOT EXISTS idx_rate_events_lookup ON rate_events(action, client_key, created_at)')

    conn.commit()
    conn.close()


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if 'user_id' not in session:
            return redirect(url_for('login'))
        return view(*args, **kwargs)
    return wrapped


def teacher_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        if session.get('role') != 'teacher':
            flash('Acceso restringido para profesores.', 'warning')
            return redirect(url_for('dashboard'))
        return view(*args, **kwargs)
    return wrapped


def event_end_at() -> datetime | None:
    raw = os.getenv('EVENT_END_AT', '').strip()
    if not raw:
        return None
    tz = ZoneInfo(EVENT_TZ)
    value = raw.replace('Z', '+00:00')
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise RuntimeError('EVENT_END_AT debe estar en formato ISO, por ejemplo 2026-05-16T13:00:00-05:00') from exc
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=tz)
    return parsed.astimezone(tz)


def event_status() -> dict:
    tz = ZoneInfo(EVENT_TZ)
    end = event_end_at()
    now = datetime.now(tz)
    if not end:
        return {'configured': False, 'closed': False, 'label': 'Evento abierto', 'end_at': None, 'tz': EVENT_TZ}
    closed = now >= end
    return {
        'configured': True,
        'closed': closed,
        'label': 'Evento cerrado' if closed else 'Evento abierto',
        'end_at': end,
        'end_label': end.strftime('%Y-%m-%d %H:%M %Z'),
        'tz': EVENT_TZ,
    }


def event_is_closed() -> bool:
    return bool(event_status()['closed'])


def client_identity() -> str:
    forwarded = request.headers.get('X-Forwarded-For', '')
    ip = forwarded.split(',')[0].strip() if forwarded else (request.remote_addr or 'unknown')
    return ip


def rate_limit(action: str, client_key: str, limit: int, window_seconds: int) -> tuple[bool, int]:
    db = get_db()
    now = time.time()
    threshold = now - window_seconds
    db.execute('DELETE FROM rate_events WHERE created_at < ?', (threshold,))
    count = db.execute(
        'SELECT COUNT(*) cnt FROM rate_events WHERE action = ? AND client_key = ? AND created_at >= ?',
        (action, client_key, threshold),
    ).fetchone()['cnt']
    if int(count) >= limit:
        db.commit()
        return False, window_seconds
    db.execute(
        'INSERT INTO rate_events (action, client_key, created_at) VALUES (?, ?, ?)',
        (action, client_key, now),
    )
    db.commit()
    return True, 0


def parse_int_env(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def check_login_rate_limit(username: str) -> bool:
    limit = parse_int_env('LOGIN_RATE_LIMIT', 5)
    window = parse_int_env('LOGIN_RATE_WINDOW_SECONDS', 300)
    key = f'{client_identity()}:{username.lower()}'
    allowed, _ = rate_limit('login', key, limit, window)
    if not allowed:
        flash(f'Demasiados intentos de login. Espera unos minutos antes de intentar nuevamente.', 'warning')
    return allowed


def check_flag_rate_limit(slug: str) -> bool:
    limit = parse_int_env('FLAG_RATE_LIMIT', 8)
    window = parse_int_env('FLAG_RATE_WINDOW_SECONDS', 60)
    key = f"{session.get('user_id')}:{slug}"
    allowed, _ = rate_limit('flag_submit', key, limit, window)
    if not allowed:
        flash('Demasiados envíos de flag en poco tiempo. Espera y vuelve a intentarlo.', 'warning')
    return allowed


def get_user_penalty(user_id: int) -> int:
    row = get_db().execute(
        'SELECT COALESCE(SUM(cost),0) penalty FROM hint_purchases WHERE user_id = ?',
        (user_id,),
    ).fetchone()
    return int(row['penalty'] or 0)


def get_user_solved_points(user_id: int) -> tuple[int, int]:
    row = get_db().execute(
        '''
        SELECT COUNT(*) solved, COALESCE(SUM(points), 0) score
        FROM challenges
        WHERE id IN (
            SELECT DISTINCT challenge_id
            FROM solves
            WHERE user_id = ? AND is_correct = 1
        )
        ''',
        (user_id,),
    ).fetchone()
    return int(row['solved'] or 0), int(row['score'] or 0)


def current_user_stats(user_id: int) -> dict:
    db = get_db()
    user = db.execute('SELECT username, role FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        return {
            'username': 'Unknown', 'role': 'student', 'total_challenges': 0, 'max_points': 0,
            'solved': 0, 'score': 0, 'raw_score': 0, 'hint_penalty': 0, 'progress': 0, 'recent': [],
        }
    totals = db.execute('SELECT COUNT(*) total, COALESCE(SUM(points),0) max_points FROM challenges').fetchone()
    solved_count, raw_score = get_user_solved_points(user_id)
    hint_penalty = get_user_penalty(user_id)
    net_score = max(raw_score - hint_penalty, 0)
    recent = db.execute(
        '''
        SELECT c.title, c.points, s.created_at
        FROM solves s JOIN challenges c ON c.id = s.challenge_id
        WHERE s.user_id = ? AND s.is_correct = 1
        ORDER BY s.created_at DESC LIMIT 5
        ''',
        (user_id,),
    ).fetchall()
    return {
        'username': user['username'],
        'role': user['role'],
        'total_challenges': int(totals['total']),
        'max_points': int(totals['max_points']),
        'solved': solved_count,
        'score': net_score,
        'raw_score': raw_score,
        'hint_penalty': hint_penalty,
        'progress': round((solved_count / max(int(totals['total']), 1)) * 100),
        'recent': recent,
    }


def get_scoreboard() -> list[dict]:
    db = get_db()
    students = db.execute(
        'SELECT id, username FROM users WHERE role = ? ORDER BY username ASC',
        ('student',),
    ).fetchall()
    rows: list[dict] = []
    for user in students:
        solved, raw_score = get_user_solved_points(user['id'])
        penalty = get_user_penalty(user['id'])
        rows.append({
            'username': user['username'],
            'score': max(raw_score - penalty, 0),
            'raw_score': raw_score,
            'hint_penalty': penalty,
            'solved': solved,
        })
    rows.sort(key=lambda r: (-int(r['score']), -int(r['solved']), r['username'].lower()))
    return rows


def get_score_progression(limit: int = 10) -> dict:
    db = get_db()
    total_challenges = db.execute('SELECT COUNT(*) cnt FROM challenges').fetchone()['cnt']
    if total_challenges == 0:
        return {'progression': {}, 'max_percentage': 0}
    top_usernames = [row['username'] for row in get_scoreboard()[:limit]]
    progression_data = {}
    for username in top_usernames:
        user = db.execute('SELECT id FROM users WHERE username = ?', (username,)).fetchone()
        if not user:
            continue
        events = db.execute(
            '''
            SELECT s.created_at, c.points AS delta, 1 AS is_solve
            FROM solves s JOIN challenges c ON c.id = s.challenge_id
            WHERE s.user_id = ? AND s.is_correct = 1
            UNION ALL
            SELECT hp.created_at, -hp.cost AS delta, 0 AS is_solve
            FROM hint_purchases hp
            WHERE hp.user_id = ?
            ORDER BY created_at ASC
            ''',
            (user['id'], user['id']),
        ).fetchall()
        progression = [None] * 11
        progression[0] = 0
        cumulative = 0
        solved_count = 0
        for ev in events:
            cumulative = max(cumulative + int(ev['delta']), 0)
            if int(ev['is_solve']) == 1:
                solved_count += 1
            segment = min(10, max(0, round((solved_count / total_challenges) * 10)))
            progression[segment] = cumulative
        last = 0
        for i in range(11):
            if progression[i] is None:
                progression[i] = last if i == 0 else progression[i]
            else:
                last = progression[i]
        progression_data[username] = progression
    return {'progression': progression_data, 'max_percentage': 10}


def get_category_progress(user_id: int) -> list[dict]:
    db = get_db()
    rows = db.execute(
        '''
        SELECT c.category,
               COUNT(*) total,
               SUM(CASE WHEN EXISTS (
                   SELECT 1
                   FROM solves s
                   WHERE s.challenge_id = c.id
                     AND s.user_id = ?
                     AND s.is_correct = 1
               ) THEN 1 ELSE 0 END) solved
        FROM challenges c
        GROUP BY c.category
        ORDER BY c.category ASC
        ''',
        (user_id,),
    ).fetchall()
    result = []
    for row in rows:
        solved = int(row['solved'] or 0)
        total = int(row['total'])
        result.append({
            'category': row['category'],
            'solved': solved,
            'total': total,
            'percent': round((solved / total) * 100) if total else 0,
        })
    return result


@app.context_processor
def inject_globals():
    return {'event_info': EVENT_INFO, 'event_status': event_status()}


@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return redirect(url_for('login'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        if not check_login_rate_limit(username):
            return render_template('login.html')
        db = get_db()
        user = db.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
        if user and check_password_hash(user['password_hash'], password):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        flash('Credenciales inválidas.', 'danger')
    return render_template('login.html')


@app.route('/register', methods=['POST'])
def register():
    if event_is_closed():
        flash('El evento ya cerró. El registro de nuevos participantes está deshabilitado.', 'warning')
        return redirect(url_for('login'))
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    if len(username) < 4 or len(password) < 6:
        flash('El usuario debe tener al menos 4 caracteres y la clave 6.', 'warning')
        return redirect(url_for('login'))
    db = get_db()
    try:
        db.execute(
            'INSERT INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)',
            (username, generate_password_hash(password), 'student', datetime.utcnow().isoformat()),
        )
        db.commit()
        flash('Registro exitoso. Ya puedes ingresar.', 'success')
    except sqlite3.IntegrityError:
        flash('Ese usuario ya existe.', 'warning')
    return redirect(url_for('login'))


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/dashboard')
@login_required
def dashboard():
    db = get_db()
    challenges = db.execute('SELECT * FROM challenges ORDER BY code ASC').fetchall()
    stats = current_user_stats(session['user_id'])
    scoreboard = get_scoreboard()
    category_progress = get_category_progress(session['user_id'])
    recent_activity = db.execute(
        '''
        SELECT u.username, c.title, c.points, s.created_at
        FROM solves s JOIN users u ON u.id = s.user_id JOIN challenges c ON c.id = s.challenge_id
        WHERE s.is_correct = 1
        ORDER BY s.created_at DESC LIMIT 6
        '''
    ).fetchall()
    solved_slugs = {
        row['slug'] for row in db.execute(
            '''
            SELECT c.slug FROM solves s JOIN challenges c ON c.id = s.challenge_id
            WHERE s.user_id = ? AND s.is_correct = 1
            ''',
            (session['user_id'],),
        ).fetchall()
    }
    return render_template(
        'dashboard.html',
        challenges=challenges,
        stats=stats,
        scoreboard=scoreboard,
        recent_activity=recent_activity,
        category_progress=category_progress,
        solved_slugs=solved_slugs,
    )


@app.route('/challenge/<slug>', methods=['GET', 'POST'])
@login_required
def challenge_detail(slug: str):
    db = get_db()
    challenge = db.execute('SELECT * FROM challenges WHERE slug = ?', (slug,)).fetchone()
    if not challenge:
        return redirect(url_for('dashboard'))
    already_solved = db.execute(
        '''SELECT 1 FROM solves WHERE user_id = ? AND challenge_id = ? AND is_correct = 1''',
        (session['user_id'], challenge['id'])
    ).fetchone() is not None
    purchased_hint = db.execute(
        '''SELECT * FROM hint_purchases WHERE user_id = ? AND challenge_id = ? AND hint_number = 1''',
        (session['user_id'], challenge['id'])
    ).fetchone()

    if request.method == 'POST':
        action = request.form.get('action', 'submit_flag')
        if event_is_closed():
            flash('El evento ya cerró. No se aceptan nuevas flags ni compras de pistas.', 'warning')
            return redirect(url_for('challenge_detail', slug=slug))

        if action == 'buy_hint':
            if purchased_hint:
                flash('Ya compraste la pista de este desafío.', 'info')
                return redirect(url_for('challenge_detail', slug=slug))
            cost = int(challenge['hint_cost'] or 0)
            stats = current_user_stats(session['user_id'])
            if stats['score'] < cost:
                flash(f'Necesitas al menos {cost} puntos disponibles para comprar esta pista.', 'warning')
                return redirect(url_for('challenge_detail', slug=slug))
            try:
                db.execute(
                    'INSERT INTO hint_purchases (user_id, challenge_id, hint_number, cost, created_at) VALUES (?, ?, 1, ?, ?)',
                    (session['user_id'], challenge['id'], cost, datetime.utcnow().isoformat()),
                )
                db.commit()
                flash(f'Pista desbloqueada. Se descontaron {cost} puntos del ranking.', 'success')
            except sqlite3.IntegrityError:
                db.rollback()
                flash('La pista ya estaba desbloqueada.', 'info')
            return redirect(url_for('challenge_detail', slug=slug))

        if already_solved:
            flash('Este desafío ya estaba resuelto. No se volverá a sumar puntaje.', 'info')
            return redirect(url_for('challenge_detail', slug=slug))
        if not check_flag_rate_limit(slug):
            return redirect(url_for('challenge_detail', slug=slug))

        submitted_flag = request.form.get('flag', '').strip()
        is_correct = int(check_password_hash(challenge['flag_hash'], submitted_flag))
        try:
            db.execute(
                'INSERT INTO solves (user_id, challenge_id, submitted_flag, is_correct, created_at) VALUES (?, ?, ?, ?, ?)',
                (session['user_id'], challenge['id'], submitted_flag, is_correct, datetime.utcnow().isoformat()),
            )
            db.commit()
        except sqlite3.IntegrityError:
            db.rollback()
            flash('Este desafío ya fue registrado como correcto para tu usuario.', 'info')
            return redirect(url_for('challenge_detail', slug=slug))

        if is_correct:
            flash(f'Flag correcta. +{challenge["points"]} pts', 'success')
            return redirect(url_for('challenge_detail', slug=slug))
        flash('Flag incorrecta. Intenta otra vez.', 'danger')

    return render_template(
        'challenge.html',
        challenge=challenge,
        already_solved=already_solved,
        purchased_hint=purchased_hint,
        event_closed=event_is_closed(),
    )


@app.route('/challenges')
@login_required
def challenges():
    db = get_db()
    chs = db.execute('SELECT * FROM challenges ORDER BY code ASC').fetchall()
    stats = current_user_stats(session['user_id'])
    scoreboard = get_scoreboard()
    solved_slugs = {
        row['slug'] for row in db.execute(
            '''
            SELECT c.slug FROM solves s JOIN challenges c ON c.id = s.challenge_id
            WHERE s.user_id = ? AND s.is_correct = 1
            ''',
            (session['user_id'],),
        ).fetchall()
    }
    categories = sorted({ch['category'] for ch in chs})
    return render_template(
        'challenges.html',
        challenges=chs,
        stats=stats,
        scoreboard=scoreboard,
        solved_slugs=solved_slugs,
        categories=categories,
    )


@app.route('/ranking')
@login_required
def ranking():
    db = get_db()
    stats = current_user_stats(session['user_id'])
    scoreboard = get_scoreboard()
    max_score = stats['max_points'] or 1
    board = []
    for idx, row in enumerate(scoreboard, start=1):
        score = int(row['score'])
        board.append({
            'rank': idx,
            'username': row['username'],
            'score': score,
            'raw_score': int(row['raw_score']),
            'hint_penalty': int(row['hint_penalty']),
            'solved': int(row['solved']),
            'is_me': row['username'] == stats['username'],
            'pct': round(score / max_score * 100),
        })
    active = sum(1 for r in board if r['score'] > 0)
    total_flags = db.execute('SELECT COUNT(*) cnt FROM solves WHERE is_correct = 1').fetchone()['cnt']
    avg_score = round(sum(r['score'] for r in board) / len(board)) if board else 0
    top_challenge = db.execute(
        '''
        SELECT c.title, c.category, COUNT(s.id) cnt
        FROM solves s JOIN challenges c ON c.id = s.challenge_id
        WHERE s.is_correct = 1
        GROUP BY c.id ORDER BY cnt DESC LIMIT 1
        '''
    ).fetchone()
    category_stats = db.execute(
        '''
        SELECT c.category,
               COUNT(DISTINCT c.id) total_challenges,
               COUNT(s.id) total_solves
        FROM challenges c
        LEFT JOIN solves s ON s.challenge_id = c.id AND s.is_correct = 1
        GROUP BY c.category
        ORDER BY total_solves DESC
        '''
    ).fetchall()
    max_cat = max((r['total_solves'] for r in category_stats), default=1) or 1
    progression_data = get_score_progression(10)
    return render_template(
        'ranking.html',
        stats=stats,
        board=board,
        active_participants=active,
        total_flags=total_flags,
        avg_score=avg_score,
        top_challenge=top_challenge,
        category_stats=category_stats,
        max_cat=max_cat,
        score_progression=progression_data['progression'],
        max_progression_pct=progression_data['max_percentage'],
    )


@app.route('/ranking/export.csv')
@login_required
@teacher_required
def ranking_export_csv():
    output = StringIO()
    writer = csv.writer(output)
    writer.writerow(['rank', 'username', 'net_score', 'raw_score', 'hint_penalty', 'flags_solved', 'exported_at_utc'])
    exported_at = datetime.utcnow().isoformat()
    for rank, row in enumerate(get_scoreboard(), start=1):
        writer.writerow([rank, row['username'], row['score'], row['raw_score'], row['hint_penalty'], row['solved'], exported_at])
    filename = f"ranking_ctf_futuro_hacker_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        output.getvalue(),
        mimetype='text/csv; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename={filename}'},
    )


@app.route('/progress')
@login_required
def progress():
    db = get_db()
    stats = current_user_stats(session['user_id'])
    category_progress = get_category_progress(session['user_id'])
    scoreboard = get_scoreboard()
    my_rank = next(
        (i + 1 for i, r in enumerate(scoreboard) if r['username'] == stats['username']),
        len(scoreboard),
    )
    solved = db.execute(
        '''
        SELECT c.slug, c.code, c.title, c.category, c.difficulty, c.points,
               s.created_at as solved_at
        FROM solves s JOIN challenges c ON c.id = s.challenge_id
        WHERE s.user_id = ? AND s.is_correct = 1
        ORDER BY s.created_at DESC
        ''',
        (session['user_id'],),
    ).fetchall()
    unsolved = db.execute(
        '''
        SELECT slug, title, category, difficulty, points, summary
        FROM challenges
        WHERE id NOT IN (
            SELECT challenge_id FROM solves WHERE user_id = ? AND is_correct = 1
        )
        ORDER BY points ASC LIMIT 4
        ''',
        (session['user_id'],),
    ).fetchall()
    completed_cats = {r['category'] for r in category_progress if r['solved'] == r['total'] and r['total'] > 0}
    solved_count = stats['solved']
    achievements = [
        {'key': 'primera_sangre', 'name': 'Primera Sangre',  'desc': 'Capturaste tu primera flag',              'unlocked': solved_count >= 1,                                                        'color': 'green'},
        {'key': 'en_racha',       'name': 'En Racha',        'desc': '5 desafíos resueltos',                   'unlocked': solved_count >= 5,                                                        'color': 'orange'},
        {'key': 'imparable',      'name': 'Imparable',       'desc': '10 desafíos resueltos',                  'unlocked': solved_count >= 10,                                                       'color': 'orange'},
        {'key': 'web_hacker',     'name': 'Web Hacker',      'desc': 'Todos los retos Web completados',         'unlocked': 'Web' in completed_cats,                                                  'color': 'blue'},
        {'key': 'cryptographer',  'name': 'Criptógrafo',     'desc': 'Todos los retos de Criptografía',        'unlocked': 'Criptografía' in completed_cats,                                         'color': 'purple'},
        {'key': 'exploit_master', 'name': 'Exploit Master',  'desc': 'Todos los retos de Explotación',         'unlocked': 'Explotación' in completed_cats,                                          'color': 'red'},
        {'key': 'osint_hunter',   'name': 'OSINT Hunter',    'desc': 'Todos los retos Forense / OSINT',        'unlocked': 'Forense / OSINT' in completed_cats,                                      'color': 'yellow'},
        {'key': 'maestro',        'name': 'Maestro CTF',     'desc': 'Completaste todos los desafíos',         'unlocked': solved_count >= stats['total_challenges'] and stats['total_challenges'] > 0, 'color': 'gold'},
    ]
    return render_template(
        'progress.html', stats=stats, category_progress=category_progress, solved=solved,
        unsolved=unsolved, my_rank=my_rank, total_participants=len(scoreboard), achievements=achievements,
    )


@app.route('/teacher')
@login_required
@teacher_required
def teacher_panel():
    db = get_db()
    rows = db.execute('SELECT * FROM challenges ORDER BY code ASC').fetchall()
    flags = load_flags()
    challenges = []
    for row in rows:
        item = dict(row)
        item['flag'] = flags.get(item['slug'], '[no configurada]')
        challenges.append(item)
    return render_template('teacher.html', challenges=challenges)


@app.route('/api/scoreboard')
@login_required
def api_scoreboard():
    data = []
    for idx, row in enumerate(get_scoreboard(), start=1):
        data.append({'rank': idx, 'username': row['username'], 'score': row['score'], 'solved': row['solved']})
    return jsonify(data)


@app.route('/download/<slug>')
@login_required
def download_challenge_file(slug: str):
    db = get_db()
    challenge = db.execute('SELECT * FROM challenges WHERE slug = ?', (slug,)).fetchone()
    if not challenge:
        flash('Desafío no encontrado', 'danger')
        return redirect(url_for('challenges'))
    download_file = challenge['download_file'] if challenge else None
    if not download_file or download_file == 'NONE':
        flash('Este desafío no tiene archivos para descargar', 'warning')
        return redirect(url_for('challenge_detail', slug=slug))
    file_path = BASE_DIR / 'static' / 'downloads' / download_file
    if not file_path.exists():
        flash('Archivo no encontrado', 'danger')
        return redirect(url_for('challenge_detail', slug=slug))
    return send_file(file_path, as_attachment=True)


def flag_for(slug: str) -> str:
    return load_flags()[slug]


def can_reveal_lab_flag() -> bool:
    if event_is_closed():
        flash('El evento ya cerró. Los laboratorios siguen visibles, pero no revelan nuevas flags.', 'warning')
        return False
    return True


def reveal_lab(slug: str, title: str, explanation: str):
    if not can_reveal_lab_flag():
        return redirect(url_for('challenge_detail', slug=slug))
    return render_template('lab_result.html', challenge=CHALLENGE_BY_SLUG[slug], flag=flag_for(slug), title=title, explanation=explanation)


def norm(value: str) -> str:
    return re.sub(r'\s+', ' ', value.strip().lower())


def contains_any(value: str, terms: list[str]) -> bool:
    low = value.lower()
    return any(term.lower() in low for term in terms)


GENERIC_LABS: dict[str, dict[str, object]] = {
    'bruteforce': {
        'prompt': 'Sistema de acceso PIN. Prueba un PIN de 4 dígitos.',
        'placeholder': '0000',
        'check': lambda v: norm(v) == '1337',
        'success': 'PIN correcto. La bóveda del reto se abrió.'
    },
    'reverse-shell-url': {
        'prompt': 'Decodifica este parámetro: %24%28cat%20%2Fflag.txt%29',
        'placeholder': 'comando decodificado',
        'check': lambda v: '$(cat /flag.txt)' in v.strip(),
        'success': 'Decodificación correcta. Identificaste el intento de sustitución de comando.'
    },
    'crypto-stego': {
        'prompt': 'Mensaje: F r a L e A a G j H u I k D l E. Ingresa solo la cadena escondida.',
        'placeholder': 'CADENA',
        'check': lambda v: v.strip() == 'FLAGHIDE',
        'success': 'Extracción correcta de caracteres significativos.'
    },
    'osint': {
        'prompt': 'Pista pública: “El usuario dejó su alias en todas partes: futuro.hacker.pe”. ¿Cuál es el alias central?',
        'placeholder': 'alias',
        'check': lambda v: norm(v) == 'futuro.hacker.pe',
        'success': 'Alias identificado correctamente.'
    },
    'race-condition': {
        'prompt': 'Verificación y uso se ejecutan en pasos separados. ¿Qué patrón describe la falla?',
        'placeholder': 'sigla o nombre',
        'check': lambda v: contains_any(v, ['toctou', 'time of check', 'race']),
        'success': 'Correcto. Es una condición de carrera tipo TOCTOU.'
    },
    'file-upload-bypass': {
        'prompt': 'El filtro bloquea nombres que terminan exactamente en .php. Propón un nombre con doble extensión que lo evada.',
        'placeholder': 'archivo.ext',
        'check': lambda v: norm(v) == 'shell.php.jpg',
        'success': 'Bypass aceptado. El filtro por extensión era insuficiente.'
    },
    'csrf': {
        'prompt': 'Formulario vulnerable: cambia correo sin token en una sesión autenticada. ¿Qué control falta?',
        'placeholder': 'control faltante',
        'check': lambda v: contains_any(v, ['csrf', 'token']),
        'success': 'Correcto. Falta un token anti-CSRF vinculado a la sesión.'
    },
    'ssrf': {
        'prompt': 'El servidor consulta una URL remota. Ingresa la IP típica de metadatos cloud que no debería ser accesible.',
        'placeholder': 'IP',
        'check': lambda v: norm(v) == '169.254.169.254',
        'success': 'Destino interno identificado.'
    },
    'logic-2fa-bypass': {
        'prompt': 'El sistema marca authenticated=true antes de validar 2FA. ¿Qué debe ocurrir antes de autenticar la sesión?',
        'placeholder': 'respuesta corta',
        'check': lambda v: contains_any(v, ['validar 2fa', 'segundo factor', '2fa', 'otp']),
        'success': 'Correcto. El segundo factor debe validarse antes de autenticar la sesión.'
    },
    'jwt-none': {
        'prompt': 'El header del token acepta un algoritmo inseguro. Ingresa el valor del algoritmo.',
        'placeholder': 'alg',
        'check': lambda v: norm(v) == 'none',
        'success': 'Correcto. alg=none no debe permitirse.'
    },
}


@app.route('/lab/<slug>', methods=['GET', 'POST'])
@login_required
def lab_generic(slug: str):
    if slug in {'sqli', 'xss', 'idor', 'command'}:
        return redirect(url_for(f'lab_{slug}'))
    if slug not in GENERIC_LABS or slug not in CHALLENGE_BY_SLUG:
        flash('Laboratorio no encontrado.', 'warning')
        return redirect(url_for('challenges'))
    lab = GENERIC_LABS[slug]
    result = None
    if request.method == 'POST':
        answer = request.form.get('answer', '')
        checker: Callable[[str], bool] = lab['check']  # type: ignore[assignment]
        if checker(answer):
            return reveal_lab(slug, 'Laboratorio resuelto', str(lab['success']))
        result = 'Respuesta incorrecta. Revisa el objetivo del reto y vuelve a intentar.'
    return render_template('lab_generic.html', challenge=CHALLENGE_BY_SLUG[slug], lab=lab, result=result, event_closed=event_is_closed())


@app.route('/lab/insecure-login', methods=['GET', 'POST'])
@login_required
def lab_insecure_login():
    slug = 'insecure-login'
    message = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        if username == 'admin' and password == 'admin123':
            return reveal_lab(slug, 'Login inseguro superado', 'El laboratorio usa credenciales débiles/hardcodeadas para demostrar el riesgo.')
        message = 'Acceso denegado. Prueba credenciales débiles comunes de laboratorio.'
    return render_template('lab_insecure_login.html', challenge=CHALLENGE_BY_SLUG[slug], message=message, event_closed=event_is_closed())


@app.route('/lab/sqli', methods=['GET', 'POST'])
@login_required
def lab_sqli():
    slug = 'sql-injection'
    query = None
    message = None
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        conn = sqlite3.connect(':memory:')
        conn.execute('CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT)')
        conn.execute('INSERT INTO users (username, password, role) VALUES (?, ?, ?)', ('admin', 'super-secret-no-visible', 'admin'))
        query = f"SELECT id, username, role FROM users WHERE username = '{username}' AND password = '{password}'"
        try:
            row = conn.execute(query).fetchone()
        except sqlite3.Error as exc:
            message = f'Error SQL controlado: {exc}'
            row = None
        finally:
            conn.close()
        if row:
            return reveal_lab(slug, 'SQL Injection exitosa', 'Lograste que la consulta vulnerable retorne un usuario válido.')
        if message is None:
            message = 'La consulta no devolvió resultados. Ajusta tu payload.'
    return render_template('lab_sqli.html', challenge=CHALLENGE_BY_SLUG[slug], query=query, message=message, event_closed=event_is_closed())


@app.route('/lab/xss')
@login_required
def lab_xss():
    slug = 'xss-reflected'
    q = request.args.get('q', '')
    decoded = unquote(q)
    is_solved = bool(q) and '<script' in decoded.lower() and 'alert(1)' in decoded.lower()
    if is_solved and not event_is_closed():
        flag = flag_for(slug)
    else:
        flag = None
        if is_solved and event_is_closed():
            flash('El payload funciona, pero el evento ya cerró y no se revelan nuevas flags.', 'warning')
    return render_template('lab_xss.html', challenge=CHALLENGE_BY_SLUG[slug], q=q, flag=flag)


@app.route('/lab/idor')
@login_required
def lab_idor():
    slug = 'idor'
    invoice_id = request.args.get('id', '1001')
    invoices = {
        '1001': {'owner': session.get('username', 'alumno'), 'amount': 'S/ 120.00', 'description': 'Factura propia de entrenamiento'},
        '1002': {'owner': 'otro_usuario', 'amount': 'S/ 850.00', 'description': 'Factura expuesta por IDOR'},
    }
    invoice = invoices.get(invoice_id)
    flag = None
    if invoice_id == '1002' and invoice and not event_is_closed():
        flag = flag_for(slug)
    elif invoice_id == '1002' and event_is_closed():
        flash('El IDOR fue identificado, pero el evento ya cerró y no se revelan nuevas flags.', 'warning')
    return render_template('lab_idor.html', challenge=CHALLENGE_BY_SLUG[slug], invoice_id=invoice_id, invoice=invoice, flag=flag)


@app.route('/lab/command', methods=['GET', 'POST'])
@login_required
def lab_command():
    slug = 'command-injection'
    output = None
    host = ''
    if request.method == 'POST':
        host = request.form.get('host', '').strip()
        # Simulador seguro: no ejecuta comandos reales en el sistema operativo.
        output_lines = [f'$ ping -c 1 {host}', 'PING simulado: 1 paquete transmitido, 1 recibido']
        lowered = host.lower().replace(' ', '')
        injected = (';' in host or '&&' in host or '|' in host) and ('cat/flag.txt' in lowered or 'cat/flag' in lowered)
        if injected and not event_is_closed():
            output_lines.append(flag_for(slug))
        elif injected and event_is_closed():
            output_lines.append('[payload detectado, evento cerrado]')
        output = '\n'.join(output_lines)
    return render_template('lab_command.html', challenge=CHALLENGE_BY_SLUG[slug], host=host, output=output, event_closed=event_is_closed())


@app.route('/debug/ranking')
@login_required
@teacher_required
def debug_ranking():
    stats = current_user_stats(session['user_id'])
    progression_data = get_score_progression(10)
    stats_dict = {k: v for k, v in stats.items() if k != 'recent'}
    return {
        'stats': stats_dict,
        'scoreboard': get_scoreboard(),
        'score_progression': progression_data['progression'],
        'max_progression_pct': progression_data['max_percentage'],
        'event_status': event_status(),
    }


@app.route('/health')
def health():
    status = event_status()
    return {'status': 'ok', 'mode': 'single-web-app', 'database': str(DB_PATH), 'event_closed': status['closed']}


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=int(os.getenv('PORT', '8000')), debug=False)
