# Backend/API — Sistema de Asistencias · Bloque 2 · v7

Backend central entre **APK para Técnicos**, **APK para Conductores**, futuro **Panel de Control** y PostgreSQL. Las APK nunca contienen credenciales de PostgreSQL/Neon.

## Alcance cerrado del Bloque 2
- Autenticación JWT y `/api/me`.
- Sedes y recursos.
- Crear y consultar asistencias.
- Asistencias disponibles por sede para autoaceptación.
- Autoaceptación atómica por conductor; una sola asignación activa.
- Asignación por Gestor/Administrador, incluso si el conductor está en ALMUERZO.
- Estados: NUEVA → ASIGNADA/ACCEPTED → EN_CAMINO → EN_ASISTENCIA → COMPLETADA, y CANCELADA.
- Historial de cambios de estado.
- Cancelación del técnico con control de pertenencia.
- GPS centralizado y consulta de posiciones por asistencia.
- Contexto de ruta y conductores visibles al técnico.
- Almuerzo: una sesión activa, control diario de hasta 60 minutos y consulta de transcurrido; no bloquea asignaciones.
- Actividades del conductor: traslado, mantenimiento, carga/descarga, trámite, actividad administrativa, espera, otra, etc.
- Compatibilidad con endpoints usados por APK para Conductores y APK para Técnicos.

## Endpoints
### Auth
- GET `/health`
- POST `/api/auth/login`
- GET `/api/me`

### Catálogos / sede
- GET `/api/sedes`
- GET `/api/resources`

### Asistencias
- POST `/api/assistances`
- GET `/api/assistances/mine`
- GET `/api/assistances/available`
- POST `/api/assistances/:id/assign`
- POST `/api/assistances/:id/accept`
- POST `/api/assistances/:id/status`
- POST `/api/assistances/:id/cancel`
- GET `/api/assistances/:id/route-context`

### GPS
- POST `/api/locations`
- GET `/api/locations/assistance/:id`
- POST `/api/driver/location`
- GET `/api/locations/drivers/technician`

### Conductores
- POST `/api/driver/status`
- GET `/api/driver/dashboard`
- POST `/api/driver/assistances/:id/status`

### Almuerzo
- POST `/api/lunch/start`
- POST `/api/lunch/end`

### Actividades
- POST `/api/activities/start`
- POST `/api/activities/:id/end`

## Reglas operativas
1. La sede se toma de la cuenta autenticada.
2. Un conductor no puede autoaceptar una asistencia de otra sede.
3. La autoaceptación usa transacción + `FOR UPDATE` y la restricción única de asignación activa.
4. Una asistencia solo puede tener una asignación activa.
5. El Gestor/Admin puede asignar a un conductor de la misma sede aunque esté en ALMUERZO; el almuerzo no bloquea la asignación.
6. El servidor valida pertenencia antes de permitir cambios de estado o GPS asociado.
7. Los cambios de estado quedan en `historial_asistencias`.
8. Al completar/cancelar se cierra la asignación activa.
9. GPS se guarda en `gps_posiciones`; el cálculo de kilometraje se hará sobre esa trazabilidad en el panel/reportes.
10. No se crean usuarios, vehículos ni asistencias ficticias en producción.

## Construcción
Requiere Node.js 20+.

```text
npm install
npm run build
npm start
```

La compilación requiere descargar las dependencias de npm. En esta sesión el registro npm no es accesible, por lo que se validó el TypeScript estructuralmente y se dejó el proyecto listo para ejecutar `npm install && npm run build` en un entorno con acceso a npm. No se declara un arranque productivo hasta comprobar `/health` y la conexión a PostgreSQL.

## Portabilidad
El backend usa PostgreSQL mediante `DATABASE_URL`; no hay credenciales de Neon dentro de las APK. Esto permite migrar posteriormente a otro PostgreSQL/proveedor sin rehacer las APK.
