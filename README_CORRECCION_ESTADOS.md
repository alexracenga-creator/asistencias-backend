# Backend de asistencia - corrección de estados de conductor

Cambios incluidos:
- `/api/driver/status` acepta los cinco estados operativos de la APK.
- El estado y la gestión de almuerzo se actualizan en una transacción.
- `FINALIZADO` cierra actividades/almuerzo abiertos y guarda la hora de finalización; no elimina asistencias ni historial GPS.
- El mapa del gestor devuelve estado y actividad actual, respeta el filtro de sede existente y excluye conductores finalizados del listado activo.
- Migración SQL aditiva incluida en `database/migrations/20261016_driver_operational_state.sql`.

Validación realizada: `npm run build` completó correctamente. La consulta del mapa también se ejecutó contra Neon producción sin error.

No se ha compilado ni desplegado este ZIP en el equipo del usuario.

Por seguridad, el archivo `.env` original no se incluye. Conserva tu `.env` local y no lo compartas.
