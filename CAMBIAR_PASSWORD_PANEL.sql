-- Cambia la contraseña del usuario del panel a Panel2026!
-- Ejecuta en Neon SQL Editor, base neondb.
UPDATE asistencias.usuarios_panel
SET password_hash = 'scrypt$16384$8$1$RGWMTgp0HcZglqw1MBDFmA==$unhxV+x6iQVXpcyN9e4iqbXwUzmimYj2CurFejxUMkcF++aYBvhEcCqQtlW1cZeCgcUeNEyBQfbCJ+YIIusp9w==',
    actualizado_at = NOW()
WHERE usuario = 'panel.admin'
RETURNING id, usuario, rol, activo;
