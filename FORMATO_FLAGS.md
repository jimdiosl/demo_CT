# Formato para Nuevas Flags - CTF Futuro Hacker

## Instrucciones

Completa este documento con todas las nuevas flags. Cada flag debe incluir:

1. **slug** (único, sin espacios, en minúsculas, separado por guiones)
2. **code** (código como F01, F02, etc)
3. **title** (nombre del reto)
4. **category** (Web, Criptografía, Explotación, Forense/OSINT, Lógica)
5. **difficulty** (Fácil, Intermedio, Avanzado)
6. **points** (puntuación)
7. **summary** (resumen corto, 1-2 líneas)
8. **objective** (qué debe lograr el participante)
9. **content** (descripción detallada del reto)
10. **hint** (pista para ayudar)
11. **flag** (la flag correcta que debe enviar)
12. **solution** (explicación de cómo resolver)
13. **download_file** (nombre del archivo ZIP para descargar, ej: "reto1.zip" o NONE si no hay)

---

## Formato JSON (Recomendado para enviar)

Copia la siguiente estructura y rellena todos los campos:

```json
{
  "flags": [
    {
      "slug": "nombre-del-reto-1",
      "code": "F01",
      "title": "Título del Reto",
      "category": "Web|Criptografía|Explotación|Forense/OSINT|Lógica",
      "difficulty": "Fácil|Intermedio|Avanzado",
      "points": 100,
      "summary": "Resumen muy corto del reto",
      "objective": "Qué debe lograr el participante",
      "content": "Descripción detallada del reto, con contexto y detalles técnicos",
      "hint": "Pista útil para guiar al participante",
      "flag": "flag{respuesta_correcta}",
      "solution": "Explicación detallada de cómo resolver el reto",
      "download_file": "archivo.zip|NONE"
    },
    {
      "slug": "nombre-del-reto-2",
      "code": "F02",
      "title": "Otro Reto",
      "category": "Web",
      "difficulty": "Intermedio",
      "points": 150,
      "summary": "...",
      "objective": "...",
      "content": "...",
      "hint": "...",
      "flag": "...",
      "solution": "...",
      "download_file": "NONE"
    }
  ]
}
```

---

## Formato Tabla (Para referencia)

| slug | code | title | category | difficulty | points | summary | objective | content | hint | flag | solution | download_file |
|------|------|-------|----------|-----------|--------|---------|-----------|---------|------|------|----------|---------------|
| reto-1 | F01 | Título | Web | Fácil | 100 | Resumen | Objetivo | Contenido | Pista | flag{...} | Solución | archivo.zip |
| reto-2 | F02 | Otro | Crypto | Intermedio | 150 | ... | ... | ... | ... | flag{...} | ... | NONE |

---

## Notas Importantes

1. **slug**: Úsalo para la URL (ej: `/challenge/nombre-del-reto-1`)
   - Solo letras minúsculas, números y guiones
   - Sin espacios
   - Único (no repetir)

2. **code**: Debe ser secuencial y único (F01, F02, F03, etc)

3. **category**: Elige entre:
   - Web
   - Criptografía
   - Explotación
   - Forense / OSINT
   - Lógica

4. **difficulty**: Elige entre:
   - Fácil (100-150 puntos)
   - Intermedio (150-200 puntos)
   - Avanzado (200-300 puntos)

5. **flag**: 
   - Formato recomendado: `flag{descripcion_breve}`
   - Ejemplo: `flag{sql_injection_bypass}`
   - Sin espacios, solo alfanuméricos, guiones y guiones bajos

6. **download_file**:
   - Si el reto requiere un archivo para descargar, escribe el nombre: `archivo.zip`
   - Si NO hay archivo, escribe: `NONE`
   - Los archivos deben estar en: `app/static/downloads/` con el mismo nombre

---

## Archivos ZIP

Si tu reto requiere que los participantes descarguen un archivo:

1. Coloca el archivo ZIP en: `app/static/downloads/nombre-archivo.zip`
2. En el JSON, especifica: `"download_file": "nombre-archivo.zip"`
3. Se mostrará un botón "Descargar Archivos" en la página del reto
4. Los participantes podrán descargar antes de intentar resolver

---

## Ejemplo Completo

```json
{
  "flags": [
    {
      "slug": "web-sql-injection-avanzado",
      "code": "F15",
      "title": "SQL Injection Avanzado",
      "category": "Web",
      "difficulty": "Avanzado",
      "points": 250,
      "summary": "Explota una inyección SQL ciega para extraer datos sensibles",
      "objective": "Utilizar técnicas de SQL injection ciega para obtener la flag de la base de datos",
      "content": "El servidor contiene una consulta vulnerable: SELECT * FROM users WHERE id = $user_input. Debes construir un payload que extraiga la flag carácter por carácter usando time-based blind SQL injection.",
      "hint": "Usa SLEEP() o BENCHMARK() para crear retardos basados en condiciones booleanas",
      "flag": "flag{blind_sqli_time_based}",
      "solution": "Utiliza payloads como: 1' AND IF(condition, SLEEP(5), 0) -- para cada carácter de la flag",
      "download_file": "NONE"
    },
    {
      "slug": "crypto-aes-decrypt",
      "code": "F16",
      "title": "Criptografía: Descifra AES",
      "category": "Criptografía",
      "difficulty": "Intermedio",
      "points": 180,
      "summary": "Descifra un mensaje AES-128 con clave débil",
      "objective": "Recuperar el mensaje original y extraer la flag",
      "content": "Se proporciona un archivo cifrado y pistas sobre la clave. La clave es una palabra común de 4 letras.",
      "hint": "Intenta con palabras cortas comunes como claves; usa herramientas como 'openssl' para descifrar",
      "flag": "flag{aes_weak_key_broken}",
      "solution": "La clave es 'teste'. Usa: openssl enc -d -aes-128-cbc -in archivo.enc -K 74657374 -iv ... para descifrar",
      "download_file": "crypto-aes-challenge.zip"
    }
  ]
}
```

---

## Próximos Pasos

1. Completa el formato JSON con todas tus nuevas flags
2. Prepara los archivos ZIP (si aplica) en la carpeta `app/static/downloads/`
3. Envíame el JSON y te lo procesaré para actualizar la plataforma
4. Se añadirá automáticamente:
   - Botón de descarga en retos que lo requieran
   - Base de datos actualizada con todas las flags
   - Interfaz lista para que los participantes resuelvan

¡Avísame cuando tengas las flags listas!
