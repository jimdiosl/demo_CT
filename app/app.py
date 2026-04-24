from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from functools import wraps
from datetime import datetime

from flask import Flask, flash, g, jsonify, redirect, render_template, request, session, url_for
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
        'kind': 'text'
    },
    {
        'slug': 'reverse-shell-url', 'code': 'F02', 'title': 'Reverse Shell (URL)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Analiza parámetros codificados y encuentra el payload correcto.',
        'objective': 'Decodificar el parámetro URL y obtener la flag.',
        'content': 'Se captura la petición GET /ping?host=%24%28cat%20%2Fflag.txt%29. ¿Qué comando real se intentó ejecutar?',
        'hint': 'Decodifica la URL antes de interpretar el contenido.',
        'flag': 'flag{rev_url_2026}', 'solution': 'Decodificar %24%28cat%20%2Fflag.txt%29 da $(cat /flag.txt).',
        'kind': 'text'
    },
    {
        'slug': 'crypto-stego', 'code': 'F03', 'title': 'Cripto - Esteganografía', 'category': 'Criptografía', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Extrae un mensaje oculto a partir de texto aparentemente normal.',
        'objective': 'Detectar la cadena escondida y enviar la flag.',
        'content': 'Mensaje: F a L s i A g d o O c H u I l d D a E. Solo algunos caracteres importan.',
        'hint': 'Observa las mayúsculas.',
        'flag': 'flag{stego_caps_lock}', 'solution': 'Tomar solo las mayúsculas produce FLAGHIDE.',
        'kind': 'text'
    },
    {
        'slug': 'osint', 'code': 'F04', 'title': 'OSINT', 'category': 'Forense / OSINT', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Usa información abierta del reto para inferir la respuesta correcta.',
        'objective': 'Encontrar el identificador pedido.',
        'content': 'La pista pública del reto dice: "El usuario dejó su alias en todas partes: futuro.hacker.pe". ¿Cuál es el alias central?',
        'hint': 'No busques más allá del texto visible.',
        'flag': 'flag{futuro.hacker.pe}', 'solution': 'El alias explícito es futuro.hacker.pe.',
        'kind': 'text'
    },
    {
        'slug': 'insecure-login', 'code': 'F05', 'title': 'Web (Insecure Login)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Identifica una validación insegura en el flujo de autenticación.',
        'objective': 'Superar el login de demostración.',
        'content': 'El backend compara usuario=admin y clave=admin123 en cliente antes de bloquear la vista. ¿Qué flag devuelve al ingresar correctamente?',
        'hint': 'Es un reto conceptual, no necesitas explotar nada más.',
        'flag': 'flag{client_side_auth}', 'solution': 'La debilidad es la validación del lado cliente; la flag del flujo es flag{client_side_auth}.',
        'kind': 'text'
    },
    {
        'slug': 'xss-reflected', 'code': 'F06', 'title': 'XSS (Reflejado)', 'category': 'Web', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'Reconoce un vector de Cross-Site Scripting reflejado.',
        'objective': 'Enviar la flag asociada al payload correcto.',
        'content': 'Campo vulnerable: /search?q=. El payload mínimo debe disparar alert(1).',
        'hint': 'Piensa en una etiqueta script básica.',
        'flag': 'flag{xss_reflected_ok}', 'solution': 'Un payload representativo es <script>alert(1)</script>.',
        'kind': 'text'
    },
    {
        'slug': 'sql-injection', 'code': 'F07', 'title': 'SQL Injection', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Encuentra una inyección para omitir autenticación.',
        'objective': 'Determinar el payload clásico que convierte la condición en verdadera.',
        'content': "Consulta vulnerable: SELECT * FROM users WHERE username = '$USER' AND password = '$PASS'",
        'hint': 'Usa un payload corto en el campo password.',
        'flag': "flag{sqli_or_1_eq_1}", 'solution': "Un ejemplo clásico es ' OR '1'='1", 'kind': 'text'
    },
    {
        'slug': 'race-condition', 'code': 'F08', 'title': 'Race Condition', 'category': 'Explotación', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Comprende cómo dos acciones simultáneas pueden romper una validación.',
        'objective': 'Identificar el tipo de falla.',
        'content': 'Un endpoint verifica saldo > 0 y luego descuenta en procesos separados. Dos solicitudes simultáneas permiten doble canje.',
        'hint': 'Piensa en TOCTOU.',
        'flag': 'flag{race_toctou}', 'solution': 'Es un caso clásico de Time Of Check To Time Of Use.',
        'kind': 'text'
    },
    {
        'slug': 'file-upload-bypass', 'code': 'F09', 'title': 'File Upload (Bypass)', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Evita una restricción débil de extensión.',
        'objective': 'Reconocer un nombre de archivo que pase un filtro ingenuo.',
        'content': 'El filtro solo bloquea archivos que terminan exactamente en .php. ¿Qué nombre podría evadirlo?',
        'hint': 'Añade una extensión permitida después.',
        'flag': 'flag{shell.php.jpg}', 'solution': 'Un ejemplo común es shell.php.jpg si el servidor valida mal la extensión.',
        'kind': 'text'
    },
    {
        'slug': 'idor', 'code': 'F10', 'title': 'IDOR', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Detecta un acceso directo inseguro a objetos.',
        'objective': 'Entender cómo cambia el recurso solicitado.',
        'content': 'Perfil propio: /invoice?id=1001. Cambiar a /invoice?id=1002 muestra datos de otro usuario.',
        'hint': 'La vulnerabilidad está en el control de autorización.',
        'flag': 'flag{idor_invoice_1002}', 'solution': 'Manipular identificadores predecibles sin control de acceso produce un IDOR.',
        'kind': 'text'
    },
    {
        'slug': 'csrf', 'code': 'F11', 'title': 'CSRF', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Reconoce un formulario que cambia estado sin protección.',
        'objective': 'Identificar el control ausente.',
        'content': 'El formulario de cambio de correo no usa token y acepta POST autenticado desde otro sitio.',
        'hint': 'Falta un mecanismo anti-CSRF.',
        'flag': 'flag{missing_csrf_token}', 'solution': 'La mitigación clave es un token CSRF vinculado a la sesión.',
        'kind': 'text'
    },
    {
        'slug': 'command-injection', 'code': 'F12', 'title': 'Command Injection', 'category': 'Explotación', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Inyecta un comando adicional en una utilidad de red vulnerable.',
        'objective': 'Construir un payload de demostración.',
        'content': 'El backend ejecuta ping -c 1 <host>. Necesitas concatenar un segundo comando para leer /flag.txt.',
        'hint': 'Usa ; o && según el caso.',
        'flag': 'flag{cmd_cat_flag}', 'solution': 'Un payload ilustrativo es 127.0.0.1;cat /flag.txt',
        'kind': 'text'
    },
    {
        'slug': 'ssrf', 'code': 'F13', 'title': 'SSRF', 'category': 'Web', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Haz que el servidor consulte un recurso interno.',
        'objective': 'Detectar el destino típico del metadato interno.',
        'content': 'La aplicación obtiene una URL remota enviada por el usuario. El recurso sensible vive en http://169.254.169.254/latest/meta-data/',
        'hint': 'Piensa en metadatos cloud.',
        'flag': 'flag{ssrf_metadata_internal}', 'solution': 'El SSRF apunta a 169.254.169.254 para acceder a metadatos internos.',
        'kind': 'text'
    },
    {
        'slug': 'logic-2fa-bypass', 'code': 'F14', 'title': 'Logic Flaw (2FA Bypass)', 'category': 'Lógica', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Comprende un fallo de flujo que permite saltarse el segundo factor.',
        'objective': 'Identificar el error de diseño.',
        'content': 'Tras login exitoso, el servidor marca session["authenticated"]=true antes de validar el código 2FA.',
        'hint': 'El problema es de orden en el flujo.',
        'flag': 'flag{2fa_flow_bypass}', 'solution': 'Nunca debe marcarse la sesión como autenticada antes de completar el segundo factor.',
        'kind': 'text'
    },
    {
        'slug': 'jwt-none', 'code': 'F15', 'title': 'JWT (None Algorithm)', 'category': 'Criptografía', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Identifica una configuración JWT insegura.',
        'objective': 'Detectar el algoritmo inválido.',
        'content': 'El verificador acepta tokens con header {"alg":"none"}.',
        'hint': 'Nunca debe permitirse ese valor en producción.',
        'flag': 'flag{jwt_none_alg}', 'solution': 'Aceptar alg=none permite falsificar tokens sin firma.',
        'kind': 'text'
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
            solution TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS solves (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            challenge_id INTEGER NOT NULL,
            submitted_flag TEXT NOT NULL,
            is_correct INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(user_id, challenge_id, is_correct) ON CONFLICT IGNORE,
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
        (slug, code, title, category, difficulty, points, summary, objective, content, hint, flag, solution)
        VALUES (:slug, :code, :title, :category, :difficulty, :points, :summary, :objective, :content, :hint, :flag, :solution)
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


@app.route('/teacher')
@login_required
@teacher_required
def teacher_panel():
    db = get_db()
    challenges = db.execute('SELECT * FROM challenges ORDER BY code ASC').fetchall()
    return render_template('teacher.html', challenges=challenges)


@app.route('/api/scoreboard')
@login_required
def api_scoreboard():
    data = []
    for idx, row in enumerate(get_scoreboard(), start=1):
        data.append({'rank': idx, 'username': row['username'], 'score': row['score'], 'solved': row['solved']})
    return jsonify(data)


@app.route('/health')
def health():
    return {'status': 'ok', 'mode': 'single-web-app', 'database': str(DB_PATH)}


if __name__ == '__main__':
    init_db()
    app.run(host='0.0.0.0', port=int(os.getenv('PORT', '8000')), debug=True)
