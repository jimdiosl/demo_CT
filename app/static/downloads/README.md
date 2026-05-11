# Archivos para Descargar - Desafíos CTF

Este directorio contiene los archivos que los jugadores pueden descargar como parte de los desafíos.

## Cómo agregar un archivo para descargar:

1. **Coloca el archivo aquí** en esta carpeta (`app/static/downloads/`)
   - Ejemplo: `reto_cripto.zip`, `malware.exe`, `imagen.png`, etc.

2. **En el formulario del desafío:**
   - Crea o edita un desafío en el panel de profesor
   - El campo "Archivo para descargar" estará disponible después de crear el desafío inicialmente
   - Indica el nombre exacto del archivo (ejemplo: `reto_cripto.zip`)

3. **Los jugadores verán:**
   - Un botón "Descargar Archivos" en la vista del desafío
   - Al hacer clic, descargarán el archivo desde esta carpeta

## Estructura:

```
app/static/downloads/
├── README.md (este archivo)
├── archivo1.zip
├── archivo2.pdf
└── archivo3.exe
```

## Nota:

- El sistema solo permite descargar archivos que estén en esta carpeta exacta
- No incluyas rutas completas en el campo de desafío, solo el nombre del archivo
- Asegúrate de que el nombre del archivo sea exacto (distingue mayúsculas y minúsculas)
