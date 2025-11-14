# Examen Práctico – Sistema de Autenticación (MySQL + MongoDB)

Este proyecto implementa un **sistema de autenticación en Python** que integra:

- **MySQL (Clever Cloud)** para el manejo de usuarios y autenticación.
- **MongoDB Atlas** (BD `examen`) para perfiles de usuario y registro de actividades (logs).
- **bcrypt** para almacenar contraseñas de forma segura (hasheadas).
- Manejo de sesión de usuario en memoria.

---

## Estructura del proyecto

Archivos principales:

- `main.py` → Código del sistema de autenticación.
- `.env` → Variables de entorno con credenciales de MySQL y MongoDB.
- (Opcional) `mysql_examen.sql` → Script para crear la tabla `usuarios` en MySQL.
- (Opcional) `mongo_examen.js` → Creación de colecciones e índices en la BD `examen`.

---

- **Python** 3.9 o superior
- Cuenta en:
  - **Clever Cloud** (MySQL en la nube)
  - **MongoDB Atlas** (cluster y BD `examen`)

Instalar con:

```bash
python3 -m pip install mysql-connector-python pymongo bcrypt python-dotenv certifi
