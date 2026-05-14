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
        'slug': 'android-app-analysis', 'code': 'F01', 'title': 'Android App Security', 'category': 'APP', 'difficulty': 'Difícil', 'points': 300,
        'summary': 'Analiza una aplicación Android para encontrar credenciales o información sensible oculta.',
        'objective': 'Descargar el APK, decompilarlo y encontrar la flag.',
        'content': 'Se proporciona una aplicación Android compilada. La aplicación aparenta ser un simple gestor de contraseñas, pero contiene información sensible hardcodeada en el código. Tu tarea es extraer la aplicación, analizarla y encontrar la flag.',
        'hint': 'El código compilado puede ser descompilado. Busca dentro de los recursos o cadenas de texto de la aplicación.',
        'flag': 'flag{4CTU4L1Z4_TU_F0N3}', 'solution': 'Descargar y extraer el APK, luego analizar el contenido para encontrar la flag oculta en el código o recursos de la aplicación.',
        'kind': 'text', 'download_file': 'android_challenge.zip'
    },
    {
        'slug': 'the-unique-one', 'code': 'F02', 'title': 'The Unique One', 'category': 'Reversing', 'difficulty': 'Difícil', 'points': 250,
        'summary': 'Analiza un script Python ofuscado para descubrir qué hace y encontrar el valor único que genera.',
        'objective': 'Ejecutar o analizar el script proporcionado y descubrir la flag que revela.',
        'content': 'La historia habla por si sola...',
        'hint': 'Intenta ejecutar el script, observa su comportamiento y qué genera como salida. La lógica es más simple de lo que parece.',
        'flag': 'flag{3L_ⓊN1C0_GR4ND£}', 'solution': 'Ejecutar el archivo y analizar el código para entender la operación que realiza. La flag es el resultado único que genera el programa.',
        'kind': 'text', 'download_file': 'U.zip'
    },
    {
        'slug': 'left4muerto2', 'code': 'F03', 'title': 'Left 4 Muerto 2', 'category': 'Reversing', 'difficulty': 'Intermedio', 'points': 250,
        'summary': 'Extrae un payload oculto de una imagen JPG y analiza código compilado para encontrar la clave.',
        'objective': 'Descubre qué se esconde en el archivo JPG y analiza el código para recuperar la flag.',
        'content': 'Lima ha caído. La capital se vino abajo y en sus calles deambulan infectados que alguna vez fueron ciudadanos comunes. El Amauta Collective, un grupo clandestino de hackers peruanos, logró interceptar una imagen propaganda que el régimen del Patronato distribuye por las redes para controlar el pánico. Pero esa foto no es solo una foto: dentro lleva embebido un mensaje cifrado que sólo los sobrevivientes con habilidades técnicas pueden recuperar  la consigna que une a la resistencia, la frase que cada célula peruana repite antes de salir a luchar. Tu misión, soldado de la red, es desempolvar las herramientas de reversing, abrir esa imagen, encontrar el código LLVM oculto que el Amauta dejó como prueba de vida, e invertirlo capa por capa hasta extraer la consigna. Recupéra la flag{...}',
        'hint': 'No todo lo que hay en un archivo está donde esperas. Busca más allá de los límites obvios.',
        'flag': 'flag{P3RU_3S_CL4V3_!}', 'solution': 'Analizar el archivo completamente, extraer el contenido oculto, descomprimirlo y estudiar la lógica de transformación para invertirla.',
        'kind': 'text', 'download_file': 'LEFT4MUERTO2.zip'
    },
    {
        'slug': 'invisible-message', 'code': 'F04', 'title': 'Mensaje Invisible', 'category': 'Esteganografía', 'difficulty': 'Fácil', 'points': 150,
        'summary': 'Descubre un mensaje oculto dentro de un texto.',
        'objective': 'Encuentra la información escondida en el tweet y obtén la flag.',
        'content': '"Encontré este tweet de @user de 2019 hablando del meetup. Se veía venir todo lo que pasó después en este evento que se llama x󠅖󠅜󠅑󠅗󠅫󠅥󠄼󠄡󠅝󠄤󠅏󠅕󠅛󠄠󠅠󠄤󠅢󠅤󠄡󠅭9L_uL1m4-3k0P4rt1_Qv72Z"',
        'hint': 'Observa atentamente todo lo que hay en el texto.',
        'flag': 'flag{uL1m4_ek0p4rt1}', 'solution': 'Analizar el tweet completamente para encontrar información que no sea evidente a primera vista.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'soc-incident', 'code': 'F05', 'title': 'SOC Incident Response', 'category': 'Esteganografía', 'difficulty': 'Intermedio', 'points': 250,
        'summary': 'Analista de SOC: descifra un mensaje C2 interceptado de un grupo APT.',
        'objective': 'Usar las pistas de inteligencia para descifrar el payload y recuperar el mensaje original.',
        'content': 'Eres analista de turno en el SOC. A las 03:47 AM, el sistema de monitoreo detectó tráfico saliente sospechoso desde una máquina del laboratorio de redes hacia un dominio en una infraestructura conocida del grupo APT-Submarino. El payload interceptado parece ser un mensaje C2 (command and control) codificado. Tu equipo de threat intel logró interceptar también fragmentos de chat del operador antes de que cerrara la sesión. Tu objetivo: recuperar el contenido original del mensaje antes deque el atacante intente ejecutar la siguiente fase del ataque.',
        'hint': 'Los fragmentos de chat contienen información sobre el método de cifrado utilizado.',
        'flag': 'flag{ul1m4_3k0p4rty!!}', 'solution': 'Analizar el payload codificado y los fragmentos de inteligencia. Identificar el algoritmo de cifrado y los parámetros (clave, vector de inicialización, número de rondas). Aplicar las transformaciones inversas para recuperar el mensaje original.',
        'kind': 'text', 'download_file': 'csoc.zip'
    },
    {
        'slug': 'broken-rng', 'code': 'F06', 'title': 'El Cumbión Filtrado', 'category': 'Criptografía', 'difficulty': 'Intermedio', 'points': 250,
        'summary': 'Dos contratos cifrados de una disquera independiente se filtraron en redes. Tu trabajo es leer el que importa.',
        'objective': 'Recuperar el contrato original de un artista urbano cifrado con RSA, a partir de dos pares de claves públicas y sus ciphertexts. Una clave protege el contrato real con el monto del adelanto; la otra solo un mensaje señuelo de prueba.',
        'content': 'Una disquera independiente de Barranco que está firmando a la nueva ola de artistas peruanos cifra todos sus contratos digitales con RSA antes de enviarlos por correo. Dos contratos cifrados se filtraron en un grupo de Telegram de chismes farandulescos: uno es el contrato real con el monto del adelanto que recibió el artista, el otro un mensaje de prueba que el ingeniero de la disquera usó para validar el sistema. El archivo challenge1.txt contiene la clave pública (n1, e) y el ciphertext c1 del contrato; challenge2.txt contiene la clave pública (n2, e) y el ciphertext c2 del mensaje señuelo. Ambos módulos son RSA de 2048 bits con e = 65537. Atacar un solo módulo de 2048 bits por fuerza bruta es imposible.',
        'hint': 'El problema no siempre está en el algoritmo: a veces está en cómo se generaron las claves. Si el RNG del servidor tuvo un mal día, dos claves generadas con poco tiempo de diferencia pueden compartir más de lo que deberían. Compara los módulos n1 y n2 con un ojo crítico. Pista adicional: investiga "RSA common factor attack" o el paper "Mining Your Ps and Qs".',
        'flag': 'flag{sh4r3d_pr1m3s_4r3_4_t3rr1bl3_1d34_2024}', 'solution': 'Calcular p = gcd(n1, n2) revela el primo compartido entre ambas claves. Con p conocido se obtiene q1 = n1 / p, luego phi = (p-1)*(q1-1) y la clave privada d = inverse(e, phi). Finalmente se descifra con m = pow(c1, d, n1) y se convierte a bytes con long_to_bytes(m).',
        'kind': 'text', 'download_file': 'broken_rng_challenge.zip'
    },
    {
        'slug': 'reused', 'code': 'F07', 'title': 'Wallet Vacía en Miraflores', 'category': 'Criptografía', 'difficulty': 'Difícil', 'points': 350,
        'summary': 'Un trader cripto de TikTok dijo que se programó su propia wallet desde cero. Ahora alguien le está vaciando los fondos.',
        'objective': 'Descifrar un mensaje cifrado con AES-256-GCM cuya clave fue derivada de un intercambio ECDH con la clave privada de un trader cripto. Para obtenerla, debes explotar una vulnerabilidad en dos transacciones firmadas que el trader publicó en una red social.',
        'content': 'Un trader peruano bastante conocido en TikTok, de esos que graban sus videos en la terraza de un café en Miraflores hablando de Bitcoin mientras toma flat white, presume de que él mismo se programó su wallet "desde cero, con IA". Esta semana publicó capturas de pantalla de dos transacciones firmadas digitalmente con ECDSA sobre la curva secp256k1, junto con su clave pública para que "cualquiera pueda verificar que es transparente". Un investigador anónimo nos pasó también un mensaje cifrado dirigido al trader: alguien le envió instrucciones de pago usando AES-256-GCM con una clave derivada por ECDH, incluyendo su clave pública efímera. El archivo challenge.json contiene la clave pública del trader, ambas firmas (r, s) con los mensajes en texto plano, la clave pública efímera del remitente, el nonce de AES, el ciphertext y el tag de autenticación. El hash usado en ECDSA es SHA-256 sobre los bytes crudos del mensaje. La clave AES se deriva como SHA256(shared_x.to_bytes(32, "big")). Si descifras el mensaje antes que el ladrón, todavía puedes avisarle.',
        'hint': 'El título es la pista principal: algo se reutiliza, y eso es justo lo que NUNCA debe pasar en ECDSA. Observa los valores de las dos firmas con detalle: en una implementación correcta, dos firmas distintas se ven completamente diferentes. Si algo coincide entre ellas, la clave privada está a unas pocas líneas de aritmética modular de ser tuya. Pista adicional: investiga "ECDSA nonce reuse" y la fórmula de despeje de k. Una vez tengas la clave privada, recuerda que en ECDH priv_A * pub_B = priv_B * pub_A.',
        'flag': 'flag{3CDS4_n0nc3_r3us3_br0k3_S0ny_PS3_4nd_n0w_y0u_t00_GG}', 'solution': 'Atravesar cuatro fases encadenadas. (1) Detectar nonce reuse verificando que r1 == r2. (2) Recuperar k y la clave privada d con aritmética modular sobre el orden n de la curva: k = ((h1 - h2) * pow(s1 - s2, -1, n)) % n y luego d = ((s1 * k - h1) * pow(r1, -1, n)) % n. (3) Hacer ECDH cargando el punto efímero (ex, ey) sobre la curva y calculando shared = d * ephemeral_pub, tomando la coordenada x. (4) Derivar la clave AES como SHA256(shared_x.to_bytes(32, "big")) y descifrar con AES.new(aes_key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag). No hay feedback parcial: un fallo en cualquier fase produce basura.',
        'kind': 'text', 'download_file': 'reused_challenge.zip'
    },
    {
        'slug': 'mensaje-del-decano', 'code': 'F08', 'title': 'El Mensaje del Decano', 'category': 'Criptografía', 'difficulty': 'Intermedio', 'points': 200,
        'summary': 'Un correo cifrado de la Universidad de Lima se filtró antes de llegar a su destinatario. Descífralo para obtener un código de acceso exclusivo.',
        'objective': 'Recuperar el código de acceso al laboratorio del pabellón T contenido dentro de un correo cifrado interceptado, y enviarlo en el formato flag{...}.',
        'content': 'Acaba de filtrarse en un grupo de WhatsApp de la Universidad de Lima un correo cifrado que la dirección de la Facultad de Ingeniería envió a un solo estudiante seleccionado para un programa exclusivo de seguridad informática, de esos que dan beca completa y prácticas pagadas en empresas top. El grupo está ardiendo porque dicen que el seleccionado se enteró antes que el resto y se está agarrando ventaja injusta. El correo contiene un código personal de acceso al laboratorio del pabellón T, donde se desarrolla el programa. El archivo mensaje_cifrado.txt contiene el correo tal como salió del servidor de la facultad. Si lo descifras primero, el código de acceso es tuyo.',
        'hint': 'No es cifrado moderno (ni AES, ni RSA, ni curvas elípticas): es un método clásico anterior al siglo XX. Observa el ciphertext: solo las letras A-Z están alteradas, mientras que números, signos de puntuación y espacios se mantienen intactos. Eso descarta varios candidatos clásicos. La clave es una palabra corta relacionada con la institución remitente. Herramientas útiles: dCode, CyberChef.',
        'flag': 'flag{V1g3n3r3C1ph3rUL1m41962}', 'solution': 'Identificar el cifrado como Vigenère por sus características (solo afecta letras A-Z, preserva el resto, es clásico). La clave es ULIMA (cinco letras, acrónimo de la Universidad de Lima). Descifrar con cualquier herramienta de Vigenère (dCode, CyberChef con la operación "Vigenère Decode" y clave ULIMA) o con un script propio. El mensaje descifrado revela una línea CODIGO: V1g3n3r3C1ph3rUL1m41962 que debe envolverse en el formato flag{...} para validarse.',
        'kind': 'text', 'download_file': 'mensaje_decano_challenge.zip'
    },
    {
        'slug': 'red-this', 'code': 'F09', 'title': 'Red This', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Explota un sistema de consultas protegido con filtros inadecuados para escalar privilegios.',
        'objective': 'Acceder como administrador y recuperar la flag desde la base de datos.',
        'content': 'Una aplicación web permite consultar citas célebres desde una base de datos. El servidor implementó un filtro para bloquear consultas que contengan ciertas palabras, pero hay una brecha en la lógica. Debes identificar la vulnerabilidad para elevar tu privilegio y acceder a contenido restringido.',
        'hint': 'Los filtros son solo tan fuertes como su implementación. A veces la clave para acceder a lo prohibido está en lo permitido.',
        'flag': 'flag{b3b4_w4s_h3r3}', 'solution': 'Analizar el filtro de seguridad, identificar qué datos son accesibles sin privilegios, usar esa información para elevar privilegios, y luego acceder a la flag.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'jwtf', 'code': 'F10', 'title': 'JWTF', 'category': 'Web', 'difficulty': 'Intermedio', 'points': 150,
        'summary': 'Bypassea un sistema de tokens JWT con una lista de revocación para acceder a contenido restringido.',
        'objective': 'Obtener acceso admin y recuperar la flag desde el endpoint protegido.',
        'content': 'Un servidor web utiliza JWT para autenticación con un sistema de revocación para tokens admin conocidos. Al visitarlo recibes un token no-admin. El servidor posee un endpoint /flag que devuelve la flag solo si tienes privilegios admin y tu token no está revocado. Explora los endpoints disponibles para encontrar la manera de bypassear la protección.',
        'hint': 'A veces la seguridad está en cómo se comparan las cosas, no solo en qué se compara.',
        'flag': 'flag{3l_p0110_n0_3St4_v1v0}', 'solution': 'Analizar los endpoints disponibles, entender cómo funciona la lista de revocación, identificar una debilidad en la lógica de comparación o validación, y explotarla para acceder a la flag.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'wembsoncket', 'code': 'F11', 'title': 'Wembsoncket', 'category': 'Web', 'difficulty': 'Avanzado', 'points': 200,
        'summary': 'Explota un sistema de chat en tiempo real para obtener privilegios admin a través de un bot automático.',
        'objective': 'Usar el bot de verificación de URLs para acceder a contenido restringido como administrador.',
        'content': 'Una aplicación de chat en tiempo real permite enviar mensajes y URLs. El servidor tiene un bot automático que visita las URLs para verificar si están activas. El endpoint /getFlag devuelve la flag pero solo si tienes privilegios de administrador. Cuando el bot visita una URL, lo hace con credenciales especiales. Encuentra la manera de aprovechar esto para obtener la flag.',
        'hint': 'Piensa en lo que el bot puede hacer por ti cuando visita una página que tú controlas.',
        'flag': 'flag{N1c0ol4_p0rc311a_3n_sp0r7_b0ys}', 'solution': 'Identificar cómo interactúa el bot con las URLs que envías. Crear una página que aproveche el contexto en el que se ejecuta cuando el bot la visita. Usar ese acceso para obtener la flag con privilegios elevados.',
        'kind': 'text', 'download_file': 'NONE'
    },
    {
        'slug': 'archivo-qhapaq-i-el-primer-nudo', 'code': 'F12', 'title': 'Archivo Qhapaq I — El Primer Nudo', 'category': 'Forensics', 'difficulty': 'Fácil', 'points': 100,
        'summary': 'El Instituto Qhapaq de Patrimonio Digital recibió una imagen anónima de un quipu junto a una nota. Algo está atado al final de la cuerda.',
        'objective': 'Analizar el PNG entregado, recuperar la información oculta más allá del IEND, y descifrar el archivo embebido usando una pista escondida en el mensaje anónimo.',
        'content': 'Primera entrega de la cuatrilogía Archivo Qhapaq. El SOC del IQPD recibió un PNG (nudo_01.png) y un mensaje anónimo (mensaje_anonimo.txt). La imagen parece una simple fotografía pero contiene un ZIP cifrado AES-256 embebido tras el chunk IEND, con padding aleatorio que rompe extracciones automáticas. El mensaje anónimo contiene una cadena en base32 ("alfabeto del cuervo de treinta y dos letras") que al decodificarse revela la contraseña interna del ZIP. Dentro del ZIP hay un expediente con la flag y las pistas operativas: el usuario chaski, la hora 22:14, el código de expediente QHAPAQ-19, y una indicación de que la clave operativa que abrirá los siguientes niveles está registrada en el cuaderno de campo del archivero F. (folio 47v) — material entregado en el reto Medium.',
        'hint': 'Un PNG válido puede seguir hablando después de despedirse. Los archivos pueden continuar más allá de donde el parser espera el final. El mensaje anónimo contiene información codificada en base32.',
        'flag': 'flag{el_primer_nudo_abre_el_expediente}', 'solution': 'Analizar la estructura del PNG más allá del final convencional. Buscar datos embebidos después del chunk IEND. Decodificar el mensaje anónimo. Descomprimir el archivo cifrado con la contraseña obtenida.',
        'kind': 'text', 'download_file': 'archivo_qhapaq_easy.zip'
    },
    {
        'slug': 'archivo-qhapaq-ii-cuaderno-del-quipucamayoc', 'code': 'F13', 'title': 'Archivo Qhapaq II — Cuaderno del Quipucamayoc', 'category': 'Forensics', 'difficulty': 'Intermedio', 'points': 200,
        'summary': 'El cuaderno de campo del archivero F. del IQPD apareció entre los expedientes incautados. En él hay un quipu dibujado y un segundo papel cifrado. La clave duerme entre los nudos.',
        'objective': 'Leer correctamente el quipu de cuatro cuerdas dibujado en el cuaderno, derivar la clave Vigenère sobre alfabeto castellano de 27 letras, descifrar el texto del segundo papel, y extraer la contraseña operativa que abre el ZIP del nivel siguiente.',
        'content': 'Reto crypto que conecta la cuatrilogía. El Easy revela que la clave operativa no está en ese expediente sino "registrada por el archivero F. en su cuaderno de campo". Este reto entrega dos archivos: cuaderno_archivero.png (una página escaneada del cuaderno, folio 47v, con un dibujo de un quipu de cuatro cuerdas en sistema posicional decimal, anotaciones histórico-académicas y referencias a literatura especializada) y papel_segundo.txt (un mensaje cifrado en grupos de cinco caracteres). El sistema de los quipus es real y bien documentado históricamente. Las cuatro cuerdas del cuaderno codifican números que mapean a letras del alfabeto castellano completo (27 letras, incluida la eñe). La clave derivada de estos números descifra el segundo papel revelando una contraseña operativa que será usada en los niveles siguientes.',
        'hint': 'El cuaderno contiene referencias a literatura histórica sobre quipus. El sistema es posicional decimal. La nota del cuaderno menciona "27 letras. Con eñe. Importa." indicando usar el alfabeto castellano completo. Las cuatro cuerdas codifican cuatro números que dan cuatro letras.',
        'flag': 'flag{el_primer_nudo_abre_el_expediente}', 'solution': 'Leer el quipu del cuaderno usando el sistema posicional decimal. Mapear los números obtenidos a letras del alfabeto castellano de 27. Derivar la clave. Descifrar el segundo papel. Extraer la contraseña operativa.',
        'kind': 'text', 'download_file': 'archivo_qhapaq_medium.zip'
    },
    {
        'slug': 'archivo-qhapaq-iii-la-ruta-del-chaski', 'code': 'F14', 'title': 'Archivo Qhapaq III — La Ruta del Chaski', 'category': 'Forensics', 'difficulty': 'Difícil', 'points': 250,
        'summary': 'El SOC capturó 18 minutos de tráfico desde HUACA-07. El chaski no envió el expediente por un solo camino: lo fragmentó por tres canales distintos.',
        'objective': 'Analizar el PCAP, identificar los tres canales de exfiltración (HTTP, DNS, ICMP), reconstruir el payload.zip a partir de los fragmentos, validar contra los hashes del SOC y descomprimir con la contraseña obtenida en el reto Medium.',
        'content': 'Tercer reto de la cuatrilogía Archivo Qhapaq. Continúa la cadena: el Medium aportó la contraseña derivada del cuaderno del archivero. Se entregan ruta_del_chaski.pcapng (PCAP con ~144 paquetes en formato libpcap clásico) y nota_soc.txt (que declara los SHA-256 objetivo de cada fragmento y del ZIP final). El tráfico relevante está mezclado con ruido benigno (NTP, mDNS, HTTPS de actualizaciones, GETs a dashboard.iqpd.local) y dos falsos positivos creíbles. El expediente fue fragmentado y enviado por múltiples canales de comunicación coexistentes. El ZIP reconstruido usa AES-256 y contiene la flag y las pistas para el siguiente nivel.',
        'hint': 'Tres canales distintos, tres fragmentos. El tráfico contiene ruido benigno y falsos positivos deliberadamente plantados. Busca patrones de exfiltración en los protocolos. Valida cada fragmento antes de concatenar contra los hashes esperados.',
        'flag': 'flag{el_chaski_fragmento_la_ruta}', 'solution': 'Filtrar el tráfico relevante de la ventana temporal. Identificar los fragmentos en los tres canales de comunicación. Validar cada SHA-256 contra los valores esperados. Reconstruir el archivo. Descomprimir con la contraseña del reto Medium.',
        'kind': 'text', 'download_file': 'archivo_qhapaq_hard.zip'
    },
    {
        'slug': 'archivo-qhapaq-iv-el-ultimo-archivo', 'code': 'F15', 'title': 'Archivo Qhapaq IV — El Último Archivo', 'category': 'Forensics', 'difficulty': 'Avanzado', 'points': 300,
        'summary': 'HUACA-07 fue suspendido en frío. El último nudo no viajó por la red — quedó atado al alma de la máquina, repartido entre cuatro fuentes que solo hablan cuando se leen juntas.',
        'objective': 'Reconstruir la flag final correlacionando cuatro artefactos forenses distintos del host HUACA-07: dump de memoria, archivo residual, hives del registro y logs del sistema en una ventana temporal específica.',
        'content': 'Cuarto y último nivel de la cuatrilogía. Continúa desde "La Ruta del Chaski" usando: host HUACA-07, ventana 22:14:08-22:21:03 LCL (2025-09-14), archivo C:\\Users\\chaski\\AppData\\Local\\Temp\\nudo_final.tmp. Se entregan múltiples artefactos forenses: dump de memoria (64 MB con strings plantadas en regiones plausibles), EVTX sintéticos (Security, PowerShell_Operational, Sysmon) con gemelos .csv y .json, Prefetch.zip, Amcache.hve y UserAssist.dat con headers válidos, nudo_final.tmp en disco, timeline_hint.txt. La flag está dividida en múltiples fuentes correlacionadas temporalmente. Hay un HONEYPOT plantado deliberadamente que será rechazado por el checker. La respuesta correcta requiere análisis forense profundo y validación cruzada de múltiples artefactos.',
        'hint': 'Múltiples fuentes contienen fragmentos de la respuesta. Algunas están codificadas con transformaciones históricas/criptográficas. La correlación temporal es crítica entre todos los logs. Hay una flag falsa plantada con un cierre específico; el checker la rechazará.',
        'flag': 'flag{el_ultimo_nudo_no_viajo_por_la_red_quedo_en_huaca07}', 'solution': 'Analizar cada artefacto forense de forma independiente dentro de la ventana temporal. Descodificar datos donde sea necesario. Correlacionar eventos temporalmente entre todos los logs (EVTX, Prefetch, Amcache, UserAssist, memoria). Identificar y descartar las pistas falsas. Ensamblar la flag correcta.',
        'kind': 'text', 'download_file': 'archivo_qhapaq_insane.zip'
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
