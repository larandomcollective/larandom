# Fotos de la farola

Recibe las Polaroids que la gente envía desde larandom.xyz y las guarda en Cloudflare (proyecto `larandom-fotos`).

- Cada foto entra como **pendiente**. Solo sale en la web la que se aprueba, una a una.
- Galería privada: https://larandom-fotos.larandomcollective.workers.dev
- Contraseña: secreto `CLAVE` en Cloudflare > larandom-fotos > Settings > Runtime variables and secrets (10 caracteres o más). Nunca en este repositorio, que es público.
- Al subir cambios a `main`, Cloudflare actualiza solo.
