# OAuth2 con Spring Boot

Proyecto de ejemplo con un servidor de autorización OAuth 2.0 y una aplicación cliente. Permite obtener tokens y proteger endpoints con los permisos `read` y `write`.

## Estructura

- `auth-server`: servidor de autorización, puerto 9000.
- `client-app`: aplicación cliente y API protegida, puerto 8080.

## Ejecución

Abre una terminal en cada carpeta y ejecuta:

```powershell
.\mvnw.cmd spring-boot:run
