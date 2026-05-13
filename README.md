# CTF Futuro Hacker ULima · versión v3

Plataforma CTF web en **Python Flask** con temática visual **Futuro Hacker + Universidad de Lima**. Esta versión mantiene la arquitectura segura de la v2 e incorpora un rediseño integral del frontend usando la gama de colores ULima, fondo oscuro tipo hacker, grilla cyber, afiche Futuro Hacker, combi temática y logo institucional.

## Cambios principales de la v3

- Rediseño visual completo del login, dashboard, desafíos, ranking, progreso y laboratorios.
- Inclusión de assets oficiales/temáticos en `app/static/img/`:
  - `fh-lockup.png`: marca Futuro Hacker Lima.
  - `fh-wawa.png`: combi temática Futuro Hacker.
  - `fh-reference.png`: referencia visual del dashboard/afiche.
  - `ulima-logo.svg`: logo Universidad de Lima.
- Login estilo afiche, con datos del evento, listado de retos y acceso de participantes.
- Dashboard estilo panel CTF con métricas, progreso por categoría, actividad reciente, ranking y terminal visual.
- Tarjetas de retos con estilo oscuro, bordes naranjas, estados resueltos y jerarquía visual mejorada.
- Ranking con métricas rápidas, gráfico de progresión y exportación CSV para evidencias académicas.
- Laboratorios web con cabecera Futuro Hacker y rutas integradas.

## Funcionalidades conservadas de la v2

1. Las flags no viven en `app.py`; se cargan desde variables de entorno o desde un archivo privado.
2. Las flags se guardan como `flag_hash` en la base de datos.
3. Existen laboratorios web reales por reto, incluyendo:
   - `/lab/sqli`
   - `/lab/xss`
   - `/lab/idor`
   - `/lab/command`
4. Sistema de pistas con costo de puntos.
5. Cierre automático por fecha/hora usando `EVENT_END_AT`.
6. Exportación CSV del ranking en `/ranking/export.csv` para usuario docente.
7. Protección básica de tasa para login y envío de flags.
8. Bloqueo de doble puntaje por reenvío de flags ya resueltas.

## Estructura del proyecto

```text
ctf_futuro_hacker_ulima_v3/
├── app/
│   ├── app.py
│   ├── data/
│   ├── private/
│   │   ├── .gitkeep
│   │   └── flags.example.json
│   ├── static/
│   │   ├── css/
│   │   ├── downloads/
│   │   └── img/
│   │       ├── fh-lockup.png
│   │       ├── fh-reference.png
│   │       ├── fh-wawa.png
│   │       └── ulima-logo.svg
│   └── templates/
├── docker-compose.yml
├── docker-compose.dev.yml
├── Dockerfile
├── nginx/
├── scripts/
├── .env.example
└── README.md
```

## Configuración rápida

### 1. Crear archivo de entorno

```bash
cp .env.example .env
```

Edita `.env` y cambia las claves por valores propios del evento.

Variables importantes:

```bash
SECRET_KEY=cambie_este_valor
TEACHER_PASSWORD=cambie_esta_clave
STUDENT1_PASSWORD=student123
STUDENT2_PASSWORD=student123
EVENT_TZ=America/Lima
EVENT_END_AT=2026-05-16T13:00:00
CTF_FLAGS_FILE=/app/app/private/flags.json
RESET_DB=0
```

### 2. Crear archivo privado de flags

```bash
cp app/private/flags.example.json app/private/flags.json
```

Edita `app/private/flags.json` y reemplaza todas las flags de ejemplo.

Formato esperado:

```json
{
  "bruteforce": "flag{valor_privado_f01}",
  "sql-injection": "flag{valor_privado_f07}"
}
```

El archivo `flags.json` no debe versionarse. El `.gitignore` ya excluye `app/private/flags.json`.

### 3. Levantar con Docker Compose

```bash
docker compose up --build -d
```

Abrir en navegador:

```text
http://localhost:8000
```

### 4. Reiniciar competencia

Solo cuando se quiera borrar progreso, usar:

```bash
RESET_DB=1 docker compose up --build
```

Luego volver a dejar `RESET_DB=0`.

## Usuarios de prueba

Estos usuarios se crean automáticamente si no existen:

| Rol | Usuario | Contraseña por defecto |
|---|---|---|
| Docente | `teacher` | `professor123` o `TEACHER_PASSWORD` |
| Participante | `alumno1` | `student123` o `STUDENT1_PASSWORD` |
| Participante | `alumno2` | `student123` o `STUDENT2_PASSWORD` |

Para producción o evento real, cambia las contraseñas en `.env`.

## Laboratorios incluidos

| Código | Reto | Ruta |
|---|---|---|
| F01 | BruteForce | `/lab/bruteforce` |
| F02 | Reverse Shell URL | `/lab/reverse-shell-url` |
| F03 | Cripto / Esteganografía | `/lab/crypto-stego` |
| F04 | OSINT | `/lab/osint` |
| F05 | Insecure Login | `/lab/insecure-login` |
| F06 | XSS Reflejado | `/lab/xss` |
| F07 | SQL Injection | `/lab/sqli` |
| F08 | Race Condition | `/lab/race-condition` |
| F09 | File Upload Bypass | `/lab/file-upload-bypass` |
| F10 | IDOR | `/lab/idor` |
| F11 | CSRF | `/lab/csrf` |
| F12 | Command Injection | `/lab/command` |
| F13 | SSRF | `/lab/ssrf` |
| F14 | Logic Flaw 2FA Bypass | `/lab/logic-2fa-bypass` |
| F15 | JWT None Algorithm | `/lab/jwt-none` |

## Evidencias académicas

El docente puede exportar el ranking en CSV desde:

```text
/ranking/export.csv
```

El CSV contiene:

```text
rank, username, net_score, raw_score, hint_penalty, flags_solved, exported_at_utc
```

## Checklist de validación antes del evento

- [ ] Cambiar `SECRET_KEY`.
- [ ] Cambiar `TEACHER_PASSWORD`.
- [ ] Crear `app/private/flags.json` con flags reales.
- [ ] Verificar que `CTF_FLAGS_FILE` apunte a `/app/app/private/flags.json` en Docker.
- [ ] Confirmar `EVENT_END_AT` en hora local de Lima.
- [ ] Ejecutar `docker compose up --build -d`.
- [ ] Ingresar como `teacher` y revisar panel docente.
- [ ] Ingresar como `alumno1` y resolver una flag de prueba.
- [ ] Validar que reenviar la misma flag no duplique puntaje.
- [ ] Comprar una pista y confirmar descuento en ranking.
- [ ] Descargar CSV desde el panel docente o ranking.
- [ ] Revisar que el frontend muestre la identidad Futuro Hacker + ULima correctamente.

## Notas de seguridad

Esta plataforma está pensada para un evento académico controlado. Los laboratorios están implementados como simulaciones seguras o vulnerabilidades acotadas dentro del entorno web. No se deben exponer servicios administrativos ni archivos privados fuera del contenedor o servidor configurado.

