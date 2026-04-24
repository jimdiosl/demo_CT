# CTF Futuro Hacker – Plataforma web unificada

Versión replanteada para funcionar **solo en formato web**, sin máquinas virtuales ni sandboxes locales. Está diseñada para desplegarse rápido como una **única aplicación Flask** con tema visual oscuro inspirado en la propuesta de Futuro Hacker + Universidad de Lima.

## Qué cambia en esta versión

- una sola app web en lugar de múltiples servicios por reto
- **15 flags priorizadas** en vez de 27
- mismo branding visual en login, dashboard, retos y panel profesor
- despliegue más rápido: sin `docker-compose`, sin levantar 9 contenedores adicionales
- menor complejidad operativa para eventos cortos y laboratorios
- login, scoreboard, validación de flags y panel del profesor incluidos

## Temas priorizados

Se dejaron 15 retos enfocados en categorías útiles para un evento corto:

- Web
- Explotación
- Criptografía
- Forense / OSINT
- Lógica

## Distribución de retos

| ID | Tema | Nivel | Puntos |
|---|---|---:|---:|
| F01 | BruteForce | Fácil | 100 |
| F02 | Reverse Shell (URL) | Fácil | 100 |
| F03 | Cripto - Esteganografía | Fácil | 100 |
| F04 | OSINT | Fácil | 100 |
| F05 | Web (Insecure Login) | Fácil | 100 |
| F06 | XSS (Reflejado) | Fácil | 100 |
| F07 | SQL Injection | Intermedio | 150 |
| F08 | Race Condition | Intermedio | 150 |
| F09 | File Upload (Bypass) | Intermedio | 150 |
| F10 | IDOR | Intermedio | 150 |
| F11 | CSRF | Intermedio | 150 |
| F12 | Command Injection | Avanzado | 200 |
| F13 | SSRF | Avanzado | 200 |
| F14 | Logic Flaw (2FA Bypass) | Avanzado | 200 |
| F15 | JWT (None Algorithm) | Avanzado | 200 |

**Total:** 15 retos / 2100 puntos máximos.

## Arquitectura

```text
ctf-platform-web/
├── app/
│   ├── app.py
│   ├── requirements.txt
│   ├── data/
│   ├── static/
│   │   └── styles.css
│   └── templates/
│       ├── base.html
│       ├── login.html
│       ├── dashboard.html
│       ├── challenge.html
│       └── teacher.html
├── run.py
├── start.sh
├── Dockerfile
├── .env.example
└── README.md
```

## Ventajas de despliegue

Comparado con una solución de múltiples contenedores por reto:

- menos servicios que construir
- menos puertos que administrar
- menos tiempo de arranque
- menos probabilidad de fallos por networking interno
- más simple de alojar en Render, Railway, Fly.io, VPS Ubuntu o Docker standalone

## Ejecución local rápida

### Opción 1: Python directo

```bash
cd ctf-platform-web
python -m venv .venv
source .venv/bin/activate   # Linux/macOS
pip install -r app/requirements.txt
python run.py
```

Abrir en:

```text
http://localhost:8000
```

### Opción 2: Docker

```bash
docker build -t ctf-futuro-hacker .
docker run -p 8000:8000 ctf-futuro-hacker
```

## Credenciales demo

- Profesor: `teacher / professor123`
- Alumno: `alumno1 / student123`
- Alumno: `alumno2 / student123`

También se pueden registrar estudiantes desde la pantalla inicial.

## Rutas principales

- `/login`
- `/dashboard`
- `/challenge/<slug>`
- `/teacher`
- `/api/scoreboard`
- `/health`

## Recomendación de despliegue para que no demore 32 minutos

Para evitar despliegues lentos:

1. usar una **sola imagen Docker**
2. evitar servicios por cada reto
3. no compilar frontends pesados ni assets innecesarios
4. usar SQLite para MVP o PostgreSQL solo si el evento será concurrente y persistente
5. usar 2 workers de gunicorn para una instancia pequeña
6. desplegar en un VPS o PaaS con build cache activa

Con esta versión el tiempo de despliegue suele estar dominado solo por la instalación de dependencias Python y el arranque del contenedor.

## Mejoras futuras sugeridas

- hints con penalización de puntos
- importación/exportación CSV de resultados
- integración con PostgreSQL
- temporizador de evento
- activación/desactivación de retos desde panel admin
- flags dinámicas por usuario
- integración SSO institucional

## Nota de diseño

Esta versión prioriza **usabilidad, estabilidad y rapidez operativa** sobre aislamiento extremo por reto. Para un evento académico corto, eso suele dar mejor resultado logístico y menos fricción técnica.
