import mysql.connector
from mysql.connector import Error
from pymongo import MongoClient
import bcrypt
import getpass
import os
from dotenv import load_dotenv
from datetime import datetime
import certifi   

class SistemaAutenticacion:
    def __init__(self):
        """Configurar conexiones a ambas bases de datos."""
        load_dotenv()

        # ---------- Conexión a MySQL (Clever Cloud) ----------
        try:
            self.mysql_conn = mysql.connector.connect(
                host=os.getenv("MYSQL_HOST"),
                port=int(os.getenv("MYSQL_PORT", "3306")),
                user=os.getenv("MYSQL_USER"),
                password=os.getenv("MYSQL_PASSWORD"),
                database=os.getenv("MYSQL_DB"),
            )
            self.mysql_cursor = self.mysql_conn.cursor(dictionary=True)
            print("[MySQL] Conectado correctamente.")
        except Error as e:
            print(f"[ERROR] Conexión MySQL: {e}")
            self.mysql_conn = None
            self.mysql_cursor = None

        # ---------- Conexión a MongoDB (Atlas, BD examen) ----------
        try:
            mongo_uri = os.getenv("MONGO_URI")
            mongo_db_name = os.getenv("MONGO_DB", "examen")

            self.mongo_client = MongoClient(
                mongo_uri,
                tlsCAFile=certifi.where()  # 👈 usar certificados de certifi
            )
            self.mongo_db = self.mongo_client[mongo_db_name]
            self.col_usuarios = self.mongo_db["usuarios"]
            self.col_registros = self.mongo_db["registros"]  # logs
            print("[MongoDB] Conectado a 'examen'.")

        except Exception as e:
            print(f"[ERROR] Conexión MongoDB: {e}")
            self.mongo_client = None
            self.mongo_db = None
            self.col_usuarios = None
            self.col_registros = None

        # Sesión de usuario (None si nadie ha hecho login)
        self.usuario_actual = None

    # =========================================================
    #   FUNCIONES DE SEGURIDAD
    # =========================================================

    def hash_password(self, password):
        """Implementar hashing con bcrypt."""
        password_bytes = password.encode("utf-8")
        hashed = bcrypt.hashpw(password_bytes, bcrypt.gensalt())
        return hashed  # bytes

    def verificar_password(self, password, password_hash):
        """Verificar contraseña hasheada."""
        password_bytes = password.encode("utf-8")
        if isinstance(password_hash, str):
            password_hash = password_hash.encode("utf-8")
        return bcrypt.checkpw(password_bytes, password_hash)

    def registrar_log(self, usuario, accion):
        """Guardar acción en MongoDB.examen.registros (logs)."""
        if self.col_registros is None:
            return
        try:
            self.col_registros.insert_one(
                {"usuario": usuario, "accion": accion, "fecha": datetime.now()}
            )
        except Exception as e:
            print(f"[WARN] No se pudo registrar log: {e}")

    # =========================================================
    #   REGISTRO DE USUARIO
    # =========================================================

    def registrar_usuario(self):
        """Registrar usuario en MySQL y en MongoDB."""
        print("\n=== REGISTRO DE NUEVO USUARIO ===")

        username = input("Username: ").strip()
        email = input("Email: ").strip()
        password = getpass.getpass("Contraseña: ").strip()
        password2 = getpass.getpass("Confirmar contraseña: ").strip()

        # Validaciones sencillas
        if not username or not email or not password:
            print("[X] Ningún campo puede estar vacío.")
            return

        if "@" not in email:
            print("[X] Email no válido.")
            return

        if password != password2:
            print("[X] Las contraseñas no coinciden.")
            return

        # Verificar que la conexión MySQL está viva
        if not self.mysql_conn or not self.mysql_conn.is_connected():
            print("[X] No hay conexión activa a MySQL.")
            return

        try:
            # Crear un cursor nuevo para esta operación
            cursor = self.mysql_conn.cursor(dictionary=True)

            # Verificar si ya existe usuario
            cursor.execute(
                "SELECT id FROM usuarios WHERE username=%s OR email=%s",
                (username, email),
            )
            if cursor.fetchone():
                print("[X] Ya existe un usuario con ese username o email.")
                cursor.close()
                return

            # Hashear contraseña
            password_hash = self.hash_password(password).decode("utf-8")

            # Insertar en MySQL
            cursor.execute(
                """
                INSERT INTO usuarios (username, email, password_hash, rol, activo)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (username, email, password_hash, "usuario", True),
            )
            self.mysql_conn.commit()
            cursor.close()

            # Insertar perfil básico en MongoDB (colección examen.usuarios)
            if self.col_usuarios is not None:
                self.col_usuarios.insert_one(
                    {
                        "username": username,
                        "email": email,
                        "rol": "usuario",
                        "activo": True,
                        "perfil": {"nombre": "", "bio": ""},
                    }
                )

            print("[✔] Usuario registrado correctamente.")
            self.registrar_log(username, "registro_exitoso")

        except Error as e:
            print(f"[ERROR] Registro MySQL: {e}")

    # =========================================================
    #   LOGIN DE USUARIO
    # =========================================================

    def login(self):
        """Autenticar usuario usando MySQL."""
        print("\n=== LOGIN ===")
        cred = input("Username o email: ").strip()
        password = getpass.getpass("Contraseña: ").strip()

        if not self.mysql_conn or not self.mysql_conn.is_connected():
            print("[X] No hay conexión a MySQL.")
            return

        try:
            cursor = self.mysql_conn.cursor(dictionary=True)
            cursor.execute(
                """
                SELECT * FROM usuarios
                WHERE (username=%s OR email=%s) AND activo=TRUE
                """,
                (cred, cred),
            )
            usuario = cursor.fetchone()
            cursor.close()

            if not usuario:
                print("[X] Usuario no encontrado o inactivo.")
                self.registrar_log(cred, "login_fallido")
                return

            if not self.verificar_password(password, usuario["password_hash"]):
                print("[X] Contraseña incorrecta.")
                self.registrar_log(usuario["username"], "login_fallido")
                return

            # Sesión iniciada
            self.usuario_actual = usuario
            print(
                f"[✔] Bienvenido, {usuario['username']} (rol: {usuario['rol']})"
            )
            self.registrar_log(usuario["username"], "login_exitoso")

            # Pasar al menú principal del sistema autenticado
            self.mostrar_menu_principal()

        except Error as e:
            print(f"[ERROR] Login MySQL: {e}")

    # =========================================================
    #   MENÚ DESPUÉS DEL LOGIN
    # =========================================================

    def mostrar_menu_principal(self):
        """Menú después de un login exitoso."""
        while self.usuario_actual:
            print("\n=== MENÚ PRINCIPAL ===")
            print("1. Ver información del usuario logueado")
            print("2. Ver perfil")
            print("3. Editar perfil")
            print("4. Cerrar sesión")
            opcion = input("Elige una opción: ").strip()

            if opcion == "1":
                self.mostrar_usuario_logueado()
            elif opcion == "2":
                self.ver_perfil()
            elif opcion == "3":
                self.editar_perfil()
            elif opcion == "4":
                self.cerrar_sesion()
            else:
                print("[X] Opción no válida.")

    def mostrar_usuario_logueado(self):
        """Visualización de información del usuario logueado."""
        if not self.usuario_actual:
            print("[X] No hay un usuario logueado.")
            return

        print("\n=== USUARIO ACTUAL ===")
        print(f"ID: {self.usuario_actual['id']}")
        print(f"Username: {self.usuario_actual['username']}")
        print(f"Email: {self.usuario_actual['email']}")
        print(f"Rol: {self.usuario_actual['rol']}")
        print(f"Activo: {self.usuario_actual['activo']}")

    def cerrar_sesion(self):
        """Cierre de sesión."""
        if self.usuario_actual:
            self.registrar_log(self.usuario_actual["username"], "logout")
            print(
                f"[✔] Sesión cerrada para {self.usuario_actual['username']}"
            )
            self.usuario_actual = None
        else:
            print("[X] No hay sesión activa.")

    # =========================================================
    #   PERFIL (MONGO)
    # =========================================================

    def ver_perfil(self):
        if self.col_usuarios is None or self.usuario_actual is None:
            print("[X] No hay conexión a Mongo o no hay usuario.")
            return

        perfil = self.col_usuarios.find_one(
            {"username": self.usuario_actual["username"]}
        )

        print("\n=== PERFIL DE USUARIO (MongoDB) ===")
        if perfil:
            print(f"Username: {perfil.get('username')}")
            print(f"Email: {perfil.get('email')}")
            print(f"Rol: {perfil.get('rol')}")
            datos = perfil.get("perfil", {})
            print(f"Nombre: {datos.get('nombre', '')}")
            print(f"Bio: {datos.get('bio', '')}")
        else:
            print("No hay perfil para este usuario en Mongo.")

    def editar_perfil(self):
        if self.col_usuarios is None or self.usuario_actual is None:
            print("[X] No hay conexión a Mongo o no hay usuario.")
            return

        print("\n=== EDITAR PERFIL ===")
        nombre = input("Nuevo nombre: ")
        bio = input("Nueva bio: ")

        try:
            self.col_usuarios.update_one(
                {"username": self.usuario_actual["username"]},
                {"$set": {"perfil": {"nombre": nombre, "bio": bio}}},
                upsert=True,
            )
            print("[✔] Perfil actualizado.")
            self.registrar_log(self.usuario_actual["username"], "editar_perfil")
        except Exception as e:
            print(f"[ERROR] No se pudo actualizar el perfil: {e}")

    # =========================================================
    #   MENÚ PRINCIPAL (ANTES DEL LOGIN)
    # =========================================================

    def main(self):
        """Menú principal del sistema (antes del login)."""
        while True:
            print("\n=== SISTEMA DE AUTENTICACIÓN ===")
            print("1. Registrar nuevo usuario")
            print("2. Login")
            print("3. Salir")
            opcion = input("Elige una opción: ").strip()

            if opcion == "1":
                self.registrar_usuario()
            elif opcion == "2":
                self.login()
            elif opcion == "3":
                print("Saliendo del sistema...")
                break
            else:
                print("[X] Opción no válida.")


if __name__ == "__main__":
    app = SistemaAutenticacion()
    app.main()
