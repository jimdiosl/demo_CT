---
name: demo_CT project structure
description: Estructura, diseño y decisiones técnicas del proyecto CTF demo_CT (Flask + SQLite)
type: project
---

Proyecto CTF web (Flask + SQLite) para el evento "Futuro Hacker" de Ekoparty Lima.

**Stack:** Python/Flask, SQLite, Jinja2, CSS puro (sin framework).
**Arranque:** activar `.venv` y ejecutar `app/app.py` (puerto 8000).

## Estructura de archivos CSS

```
app/static/css/
  base.css       → variables, reset, card, buttons, tags, flash, utilities
  login.css      → layout login (2 columnas poster + auth panel) — NO tocar por solicitud del usuario
  dashboard.css  → topnav, sidebar, 3-column grid, hero, metrics, challenges, ranking, ticker
  challenge.css  → challenge-shell, header card, content/hint/code boxes, sidebar cards
  teacher.css    → teacher panel con acordeón y filtros
```

## Diseño dashboard

Layout de 3 columnas: `sidebar (220px) | main (1fr) | rightbar (272px)`.
- Sidebar: sticky, menú de navegación, enlace a panel profesor si role=teacher
- Main: hero → métricas (4 cards) → progreso+actividad → grid de desafíos (4 cols)
- Rightbar: sticky, ranking + info evento + hints card
- Ticker animado en el footer
- Filtro JS por categoría en los challenge cards

## Diseño challenge detail

Layout de 2 columnas: `content (1fr) | sidebar (320px)`.
- Header card: breadcrumb, título, resumen, badge dificultad, puntos
- Content: objetivo → escenario (code-box) → pista (hint-box)
- Sidebar: formulario submit flag + meta info card

## Diseño teacher panel

- Header card con stats (total, fácil, intermedio, avanzado)
- Toolbar: búsqueda + filtros por dificultad
- Lista de challenges como acordeón con JS (toggle por card)

## Rutas Flask

- `/` → redirect a dashboard o login
- `/login` (GET/POST), `/register` (POST), `/logout`
- `/dashboard` → dashboard.html
- `/challenge/<slug>` → challenge.html (GET/POST para submit flag)
- `/teacher` → teacher.html (requiere role=teacher)
- `/api/scoreboard` → JSON
- `/health` → JSON status

## Credenciales demo

- Profesor: teacher / professor123
- Estudiante: alumno1 / student123

**Why:** Login page no debe modificarse (solicitud explícita del usuario).
**How to apply:** Si hay cambios al login, confirmar con el usuario antes de proceder.
