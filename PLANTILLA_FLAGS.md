# PLANTILLA PARA NUEVAS FLAGS - CTF

Usa esta plantilla para darme tus nuevas flags. Llena todos los campos y yo las actualizo en la BD.

---

## FLAG 1

**Título:** [Nombre del desafío]
**Código:** [Código corto único, ej: CRYPTO_001]
**Categoría:** [Criptografía / Web / Reverse Engineering / Forensics / OSINT / etc]
**Dificultad:** [Fácil / Media / Difícil]
**Puntos:** [100 / 150 / 200 / etc]

**Resumen:** [Descripción corta de 1-2 líneas]

**Objetivo:** [¿Qué debe lograr el usuario? - 2-3 líneas]

**Contenido:** [Detalles del desafío - pista o información relevante]

**Pista:** [Una pista para ayudar al usuario]

**Flag:** [flag{respuesta_aqui}]

**Solución:** [Explicación de cómo resolver el desafío - 2-3 líneas]

**Archivo para descargar (opcional):** [nombre_archivo.zip o NONE]

---

## FLAG 2

**Título:** [...]
**Código:** [...]
**Categoría:** [...]
**Dificultad:** [...]
**Puntos:** [...]

**Resumen:** [...]

**Objetivo:** [...]

**Contenido:** [...]

**Pista:** [...]

**Flag:** [flag{...}]

**Archivo para descargar (opcional):** [NONE]

---

## EJEMPLO COMPLETO

**Título:** Contraseña Hasheada
**Código:** HASH_001
**Categoría:** Criptografía
**Dificultad:** Media
**Puntos:** 150

**Resumen:** Crackea el hash SHA256 para obtener la contraseña original

**Objetivo:** Debes encontrar la contraseña original del hash: a665a45920422f9d417e4867efdc4fb8a04a1f3fff1fa07e998e86f7f7a27ae3

**Contenido:** Este hash fue generado con SHA256. Puedes usar herramientas online como CrackStation o rockyou.txt wordlist

**Pista:** La contraseña es común, intenta con palabras del diccionario inglés. Pista adicional: es el nombre de un superhéroe famoso

**Flag:** flag{superman}

**Solución:** Usar una herramienta de cracking de hashes como CrackStation o hashcat con el diccionario rockyou.txt para encontrar que el hash corresponde a la palabra "superman".

**Archivo para descargar (opcional):** NONE

---

# INSTRUCCIONES DE ENVÍO

Simplemente reemplaza [EJEMPLO COMPLETO] con tus flags siguiendo el formato.
Puedes agregar tantas flags como quieras.
Envíame el archivo completo y yo lo actualizo en la BD automáticamente.

**Categorías disponibles:**
- Criptografía
- Web
- Reverse Engineering
- Forensics
- OSINT
- Steganography
- SQL Injection
- XSS
- CSRF
- Insecure Login
- Command Injection
- Race Condition
- File Upload
- IDOR
- Logic Flaw
- JWT
- And more...

**Dificultades:**
- Fácil (50-100 pts)
- Media (150 pts)
- Difícil (200+ pts)
