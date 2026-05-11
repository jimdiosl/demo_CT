from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from functools import wraps
from datetime import datetime

from flask import Flask, flash, g, jsonify, redirect, render_template, request, session, url_for, send_file
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / 'data' / 'ctf.db'
SECRET_KEY = os.getenv('SECRET_KEY', 'change-this-secret')

app = Flask(__name__)
app.config['SECRET_KEY'] = SECRET_KEY

EVENT_INFO = {
    'title': 'CTF Futuro Hacker',
    'conference': 'Ekoparty',
    'city': 'Lima',
    'date': '16 de mayo',
    'time': 'De 8:30 a 13:00 horas',
    'location': 'ULima, Auditorio O',
    'max_flags': 15,
}

CHALLENGES = [
    {
        'slug': 'bruteforce', 'code': 'F01', 'title': 'BruteForce', 'category': 'Explotación', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Encuentra la contraseña correcta probando un espacio pequeño de combinaciones.',
        'objective': 'Descubrir el PIN de acceso y enviar la flag resultante.',
        'content': 'El sistema valida un PIN numérico de 4 dígitos. Observa las pistas y prueba combinaciones de forma inteligente.',
        'hint': 'Empieza por patrones repetidos y secuencias comunes.',
        'flag': 'flag{ctf_bruteforce_2026}', 'solution': 'Probar el rango 0000-9999 o priorizar secuencias comunes hasta encontrar el PIN válido.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'reverse-shell-url', 'code': 'F02', 'title': 'Reverse Shell (URL)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Analiza parámetros codificados y encuentra el payload correcto.',
        'objective': 'Decodificar el parámetro URL y obtener la flag.',
        'content': 'Se captura la petición GET /ping?host=%24%28cat%20%2Fflag.txt%29. ¿Qué comando real se intentó ejecutar?',
        'hint': 'Decodifica la URL antes de interpretar el contenido.',
        'flag': 'flag{rev_url_2026}', 'solution': 'Decodificar %24%28cat%20%2Fflag.txt%29 da $(cat /flag.txt).',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'crypto-stego', 'code': 'F03', 'title': 'Cripto - Esteganografía', 'category': 'Criptografía', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Extrae un mensaje oculto a partir de texto aparentemente normal.',
        'objective': 'Detectar la cadena escondida y enviar la flag.',
        'content': 'Mensaje: F a L s i A g d o O c H u I l d D a E. Solo algunos caracteres importan.',
        'hint': 'Observa las mayúsculas.',
        'flag': 'flag{stego_caps_lock}', 'solution': 'Tomar solo las mayúsculas produce FLAGHIDE.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'osint', 'code': 'F04', 'title': 'OSINT', 'category': 'Forense / OSINT', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Usa información abierta del reto para inferir la respuesta correcta.',
        'objective': 'Encontrar el identificador pedido.',
        'content': 'La pista pública del reto dice: "El usuario dejó su alias en todas partes: futuro.hacker.pe". ¿Cuál es el alias central?',
        'hint': 'No busques más allá del texto visible.',
        'flag': 'flag{futuro.hacker.pe}', 'solution': 'El alias explícito es futuro.hacker.pe.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'insecure-login', 'code': 'F05', 'title': 'Web (Insecure Login)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Identifica una validación insegura en el flujo de autenticación.',
        'objective': 'Superar el login de demostración.',
        'content': 'El backend compara usuario=admin y clave=admin123 en cliente antes de bloquear la vista. ¿Qué flag devuelve al ingresar correctamente?',
        'hint': 'Es un reto conceptual, no necesitas explotar nada más.',
        'flag': 'flag{client_side_auth}', 'solution': 'La debilidad es la validación del lado cliente; la flag del flujo es flag{client_side_auth}.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'xss-reflected', 'code': 'F06', 'title': 'XSS (Reflejado)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Reconoce un vector de Cross-Site Scripting reflejado.',
        'objective': 'Enviar la flag asociada al payload correcto.',
        'content': 'Campo vulnerable: /search?q=. El payload mínimo debe disparar alert(1).',
        'hint': 'Piensa en una etiqueta script básica.',
        'flag': 'flag{xss_reflected_ok}', 'solution': 'Un payload representativo es <script>alert(1)</script>.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'sql-injection', 'code': 'F07', 'title': 'SQL Injection', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Encuentra una inyección para omitir autenticación.',
        'objective': 'Determinar el payload clásico que convierte la condición en verdadera.',
        'content': "Consulta vulnerable: SELECT * FROM users WHERE username = '$USER' AND password = '$PASS'",
        'hint': 'Usa un payload corto en el campo password.',
        'flag': "flag{sqli_or_1_eq_1}", 'solution': "Un ejemplo clásico es ' OR '1'='1", 'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'race-condition', 'code': 'F08', 'title': 'Race Condition', 'category': 'Explotación', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Comprende cómo dos acciones simultáneas pueden romper una validación.',
        'objective': 'Identificar el tipo de falla.',
        'content': 'Un endpoint verifica saldo > 0 y luego descuenta en procesos separados. Dos solicitudes simultáneas permiten doble canje.',
        'hint': 'Piensa en TOCTOU.',
        'flag': 'flag{race_toctou}', 'solution': 'Es un caso clásico de Time Of Check To Time Of Use.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'file-upload-bypass', 'code': 'F09', 'title': 'File Upload (Bypass)', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Evita una restricción débil de extensión.',
        'objective': 'Reconocer un nombre de archivo que pase un filtro ingenuo.',
        'content': 'El filtro solo bloquea archivos que terminan exactamente en .php. ¿Qué nombre podría evadirlo?',
        'hint': 'Añade una extensión permitida después.',
        'flag': 'flag{shell.php.jpg}', 'solution': 'Un ejemplo común es shell.php.jpg si el servidor valida mal la extensión.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'idor', 'code': 'F10', 'title': 'IDOR', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Detecta un acceso directo inseguro a objetos.',
        'objective': 'Entender cómo cambia el recurso solicitado.',
        'content': 'Perfil propio: /invoice?id=1001. Cambiar a /invoice?id=1002 muestra datos de otro usuario.',
        'hint': 'La vulnerabilidad está en el control de autorización.',
        'flag': 'flag{idor_invoice_1002}', 'solution': 'Manipular identificadores predecibles sin control de acceso produce un IDOR.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'csrf', 'code': 'F11', 'title': 'CSRF', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Reconoce un formulario que cambia estado sin protección.',
        'objective': 'Identificar el control ausente.',
        'content': 'El formulario de cambio de correo no usa token y acepta POST autenticado desde otro sitio.',
        'hint': 'Falta un mecanismo anti-CSRF.',
        'flag': 'flag{missing_csrf_token}', 'solution': 'La mitigación clave es un token CSRF vinculado a la sesión.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'command-injection', 'code': 'F12', 'title': 'Command Injection', 'category': 'Explotación', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Inyecta un comando adicional en una utilidad de red vulnerable.',
        'objective': 'Construir un payload de demostración.',
        'content': 'El backend ejecuta ping -c 1 <host>. Necesitas concatenar un segundo comando para leer /flag.txt.',
        'hint': 'Usa ; o && según el caso.',
        'flag': 'flag{cmd_cat_flag}', 'solution': 'Un payload ilustrativo es 127.0.0.1;cat /flag.txt',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'ssrf', 'code': 'F13', 'title': 'SSRF', 'category': 'Web', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Haz que el servidor consulte un recurso interno.',
        'objective': 'Detectar el destino típico del metadato interno.',
        'content': 'La aplicación obtiene una URL remota enviada por el usuario. El recurso sensible vive en http://169.254.169.254/latest/meta-data/',
        'hint': 'Piensa en metadatos cloud.',
        'flag': 'flag{ssrf_metadata_internal}', 'solution': 'El SSRF apunta a 169.254.169.254 para acceder a metadatos internos.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'logic-2fa-bypass', 'code': 'F14', 'title': 'Logic Flaw (2FA Bypass)', 'category': 'Lógica', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Comprende un fallo de flujo que permite saltarse el segundo factor.',
        'objective': 'Identificar el error de diseño.',
        'content': 'Tras login exitoso, el servidor marca session["authenticated"]=true antes de validar el código 2FA.',
        'hint': 'El problema es de orden en el flujo.',
        'flag': 'flag{2fa_flow_bypass}', 'solution': 'Nunca debe marcarse la sesión como autenticada antes de completar el segundo factor.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'jwt-none', 'code': 'F15', 'title': 'JWT (None Algorithm)', 'category': 'Criptografía', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Identifica una configuración JWT insegura.',
        'objective': 'Detectar el algoritmo inválido.',
        'content': 'El verificador acepta tokens con header {"alg":"none"}.',
        'hint': 'Nunca debe permitirse ese valor en producción.',
        'flag': 'flag{jwt_none_alg}', 'solution': 'Aceptar alg=none permite falsificar tokens sin firma.',
        'kind': 'text', 'download_file': 'NONE'
    },
]


def get_db() -> sqlite3.Connection:
    if 'db' not in g:
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        g.db = conn
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop('db', None)
    if db is not None:
        db.close()


def init_db() -> None:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript(
        '''
        DROP TABLE IF EXISTS solves;
        DROP TABLE IF EXISTS challenges;
        DROP TABLE IF EXISTS users;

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
            flag TEXT NOT NULL,
            solution TEXT NOT NULL,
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
        '''
    )

    now = datetime.utcnow().isoformat()
    users = [
        ('teacher', generate_password_hash('professor123'), 'teacher', now),
        ('alumno1', generate_password_hash('student123'), 'student', now),
        ('alumno2', generate_password_hash('student123'), 'student', now),
    ]
    cur.executemany('INSERT OR IGNORE INTO users (username, password_hash, role, created_at) VALUES (?, ?, ?, ?)', users)

    cur.executemany(
        '''
        INSERT OR IGNORE INTO challenges
        (slug, code, title, category, difficulty, points, summary, objective, content, hint, flag, solution, download_file)
        VALUES (:slug, :code, :title, :category, :difficulty, :points, :summary, :objective, :content, :hint, :flag, :solution, :download_file)
        ''',
        CHALLENGES,
    )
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


def current_user_stats(user_id: int) -> dict:
    db = get_db()
    user = db.execute('SELECT username, role FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        return {
            'username': 'Unknown',
            'role': 'student',
            'total_challenges': 0,
            'max_points': 0,
            'solved': 0,
            'score': 0,
            'progress': 0,
            'recent': [],
        }
    totals = db.execute('SELECT COUNT(*) total, COALESCE(SUM(points),0) max_points FROM challenges').fetchone()
    solved = db.execute(
        '''
        SELECT COUNT(*) solved, COALESCE(SUM(c.points), 0) score
        FROM solves s
        JOIN challenges c ON c.id = s.challenge_id
        WHERE s.user_id = ? AND s.is_correct = 1
        ''',
        (user_id,),
    ).fetchone()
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
        'solved': int(solved['solved'] or 0),
        'score': int(solved['score'] or 0),
        'progress': round((int(solved['solved'] or 0) / max(int(totals['total']), 1)) * 100),
        'recent': recent,
    }


def get_scoreboard() -> list[sqlite3.Row]:
    db = get_db()
    rows = db.execute(
        '''
        SELECT u.username,
               COALESCE(SUM(CASE WHEN s.is_correct = 1 THEN c.points ELSE 0 END), 0) score,
               COUNT(CASE WHEN s.is_correct = 1 THEN 1 END) solved
        FROM users u
        LEFT JOIN solves s ON s.user_id = u.id
        LEFT JOIN challenges c ON c.id = s.challenge_id
        WHERE u.role = 'student'
        GROUP BY u.id
        ORDER BY score DESC, solved DESC, username ASC
        '''
    ).fetchall()
    return rows


def get_score_progression(limit: int = 10) -> dict:
    """Get cumulative score progression by percentage of flags for top N users.
    Lines stop at the percentage where user completed their last flag."""
    db = get_db()

    # Get total number of challenges
    total_challenges = db.execute(
        'SELECT COUNT(*) cnt FROM challenges'
    ).fetchone()['cnt']

    if total_challenges == 0:
        return {'progression': {}, 'max_percentage': 0}

    # Get top N users
    top_users = db.execute(
        '''
        SELECT u.id, u.username,
               COALESCE(SUM(CASE WHEN s.is_correct = 1 THEN c.points ELSE 0 END), 0) total_score
        FROM users u
        LEFT JOIN solves s ON s.user_id = u.id
        LEFT JOIN challenges c ON c.id = s.challenge_id
        WHERE u.role = 'student'
        GROUP BY u.id
        ORDER BY total_score DESC, username ASC
        LIMIT ?
        ''',
        (limit,),
    ).fetchall()

    progression_data = {}

    for user in top_users:
        user_id = user['id']
        username = user['username']

        # Get all correct solves for this user, ordered by time
        solves = db.execute(
            '''
            SELECT s.created_at, c.points
            FROM solves s
            JOIN challenges c ON c.id = s.challenge_id
            WHERE s.user_id = ? AND s.is_correct = 1
            ORDER BY s.created_at ASC
            ''',
            (user_id,),
        ).fetchall()

        # Calculate user's current progress percentage
        num_completed = len(solves)
        user_progress_pct = (num_completed / total_challenges) * 100
        user_max_segment = int(user_progress_pct / 10)

        # Build progression array with 11 elements (0%, 10%, ..., 100%)
        progression = [None] * 11
        progression[0] = 0  # Start at 0%
        cumulative_score = 0

        if solves:
            # Get all solves and their positions
            points = []  # List of (segment_index, cumulative_score)

            for idx, solve in enumerate(solves):
                cumulative_score += solve['points']

                # Position this flag in the user's progress range (0 to user_max_segment)
                flag_progress_ratio = (idx + 1) / num_completed if num_completed > 0 else 0
                segment = int(flag_progress_ratio * user_max_segment)
                segment = min(max(1, segment), user_max_segment)

                points.append((segment, cumulative_score))

            # Fill progression with interpolation between points, up to user_max_segment only
            if points:
                for i in range(1, user_max_segment + 1):
                    # Find which two points this index falls between
                    before = None
                    after = None

                    for seg, score in points:
                        if seg <= i:
                            before = (seg, score)
                        if seg > i and after is None:
                            after = (seg, score)

                    if before and after:
                        # Interpolate between before and after
                        start_seg, start_score = before
                        end_seg, end_score = after
                        ratio = (i - start_seg) / (end_seg - start_seg)
                        progression[i] = int(start_score + (end_score - start_score) * ratio)
                    elif before:
                        # Use last known value
                        progression[i] = before[1]

        progression_data[username] = progression

    # Always show full scale from 0% to 100% on X-axis
    max_percentage = 10

    return {'progression': progression_data, 'max_percentage': max_percentage}


def get_category_progress(user_id: int) -> list[dict]:
    db = get_db()
    rows = db.execute(
        '''
        SELECT c.category,
               COUNT(c.id) total,
               SUM(CASE WHEN s.user_id = ? AND s.is_correct = 1 THEN 1 ELSE 0 END) solved
        FROM challenges c
        LEFT JOIN solves s ON s.challenge_id = c.id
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
    return {'event_info': EVENT_INFO}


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

    if request.method == 'POST':
        submitted_flag = request.form.get('flag', '').strip()
        is_correct = int(submitted_flag == challenge['flag'])
        db.execute(
            'INSERT INTO solves (user_id, challenge_id, submitted_flag, is_correct, created_at) VALUES (?, ?, ?, ?, ?)',
            (session['user_id'], challenge['id'], submitted_flag, is_correct, datetime.utcnow().isoformat()),
        )
        db.commit()
        if is_correct:
            flash(f'Flag correcta. +{challenge["points"]} pts', 'success')
            return redirect(url_for('challenge_detail', slug=slug))
        flash('Flag incorrecta. Intenta otra vez.', 'danger')
    return render_template('challenge.html', challenge=challenge, already_solved=already_solved)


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
            'solved': int(row['solved']),
            'is_me': row['username'] == stats['username'],
            'pct': round(score / max_score * 100),
        })

    active = sum(1 for r in board if r['score'] > 0)
    total_flags = db.execute(
        'SELECT COUNT(*) cnt FROM solves WHERE is_correct = 1'
    ).fetchone()['cnt']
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
    score_progression = progression_data['progression']
    max_progression_pct = progression_data['max_percentage']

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
        score_progression=score_progression,
        max_progression_pct=max_progression_pct,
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
        'progress.html',
        stats=stats,
        category_progress=category_progress,
        solved=solved,
        unsolved=unsolved,
        my_rank=my_rank,
        total_participants=len(scoreboard),
        achievements=achievements,
    )


@app.route('/teacher')
@login_required
@teacher_required
def teacher_panel():
    db = get_db()
    challenges = db.execute('SELECT * FROM challenges ORDER BY code ASC').fetchall()
    return render_template('teacher.html', challenges=challenges)


@app.route('/teacher/add-flag', methods=['POST'])
@login_required
@teacher_required
def add_flag():
    db = get_db()
    data = request.form

    required_fields = ['title', 'code', 'category', 'difficulty', 'points', 'objective', 'content', 'hint', 'flag', 'solution']
    for field in required_fields:
        if not data.get(field, '').strip():
            return jsonify({'error': f'Campo requerido: {field}'}), 400

    title = data.get('title', '').strip()
    code = data.get('code', '').strip()
    category = data.get('category', '').strip()
    difficulty = data.get('difficulty', '').strip()
    points = data.get('points', '0')
    summary = data.get('summary', '').strip()
    objective = data.get('objective', '').strip()
    content = data.get('content', '').strip()
    hint = data.get('hint', '').strip()
    flag = data.get('flag', '').strip()
    solution = data.get('solution', '').strip()
    download_file = data.get('download_file', 'NONE').strip() or 'NONE'

    try:
        points = int(points)
    except ValueError:
        return jsonify({'error': 'Puntos debe ser un número'}), 400

    slug = title.lower().replace(' ', '-')
    slug = re.sub(r'[^a-z0-9-]', '', slug)

    existing = db.execute('SELECT id FROM challenges WHERE code = ?', (code,)).fetchone()

    try:
        if existing:
            db.execute('''
                UPDATE challenges SET
                    title = ?, category = ?, difficulty = ?, points = ?,
                    summary = ?, objective = ?, content = ?,
                    hint = ?, flag = ?, solution = ?, download_file = ?
                WHERE code = ?
            ''', (title, category, difficulty, points, summary, objective, content, hint, flag, solution, download_file, code))
            status = 'actualizado'
        else:
            db.execute('''
                INSERT INTO challenges
                (code, slug, title, category, difficulty, points, summary, objective, content, hint, flag, solution, download_file)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ''', (code, slug, title, category, difficulty, points, summary, objective, content, hint, flag, solution, download_file))
            status = 'creado'

        db.commit()
        return jsonify({'success': True, 'status': status, 'message': f'Desafío {status}'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 400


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


@app.route('/debug/ranking')
@login_required
def debug_ranking():
    """Debug endpoint to show ranking data"""
    db = get_db()
    stats = current_user_stats(session['user_id'])
    scoreboard = get_scoreboard()
    progression_data = get_score_progression(10)

    # Convert stats (remove 'recent' which contains Row objects)
    stats_dict = {k: v for k, v in stats.items() if k != 'recent'}

    return {
        'stats': stats_dict,
        'scoreboard': [dict(row) for row in scoreboard],
        'score_progression': progression_data['progression'],
        'max_progression_pct': progression_data['max_percentage'],
        'users_count': len(scoreboard),
        'has_scores': any(row['score'] > 0 for row in scoreboard),
    }


@app.route('/health')
def health():
    return {'status': 'ok', 'mode': 'single-web-app', 'database': str(DB_PATH)}


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=int(os.getenv('PORT', '8000')), debug=True)
