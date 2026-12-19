# Corrección aditiva: GPS de técnico

## Cambio
- Se agregó `POST /api/technician/location` para la APK técnica.
- Requiere autenticación y rol `TECNICO`.
- Acepta coordenadas en `latitude`/`longitude` y variantes comunes (`latitud`/`longitud`, `lat`/`lon`, `lng`).
- Guarda posiciones en la tabla existente `asistencias.gps_posiciones`.
- Si se envía `assistanceId` o `assistance_id`, verifica que la asistencia exista y pertenezca al técnico autenticado.
- Valida rangos de latitud y longitud.

## Compatibilidad
No se modificaron las rutas existentes de asistencias, conductores, ubicaciones generales, estados, almuerzos ni actividades. La ruta existente `POST /api/locations` se mantiene intacta.

## Instalación prudente en Windows
1. Detener el backend.
2. Hacer una copia de seguridad de la carpeta actual del backend.
3. Extraer este ZIP sobre la carpeta existente, permitiendo reemplazar `src/server.ts` y `dist/server.js`.
4. **Conservar el archivo `.env` que ya existe**: este ZIP no lo incluye.
5. Iniciar con el mismo procedimiento habitual (`npm start` si ya está configurado).
6. Abrir la APK técnica y revisar que `POST /api/technician/location` deje de responder `404`. Con token técnico y coordenadas válidas se espera `201`; sin token se espera `401`; con otro rol se espera `403`.

La compilación TypeScript (`npm run build`) y la validación sintáctica de `dist/server.js` se completaron correctamente. La prueba real contra Neon debe hacerse en el entorno del usuario; no se ejecutó ninguna escritura en la base de datos al preparar este cambio.
