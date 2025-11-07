"""
login_proteccion_datadog_simulado.py
Login seguro (simulación). Prevención de inyección y fuerza bruta.
- Bloqueo de USUARIO: permanente (requiere intervención de administrador).
- Bloqueo de IP: temporal (ventana y duración configurables).
- Registro de eventos (simulado) para que Datadog los consuma.
"""

import re
import time
import hashlib
import hmac
import secrets
from collections import defaultdict, deque

# --------------------------
# Parámetros y estructuras globales
# --------------------------
MAX_INTENTOS_USUARIO = 5
MAX_INTENTOS_IP = 10
VENTANA_TIEMPO = 300  # 5 minutos
IP_LOCKOUT_DURATION = 1800  # 30 minutos

# Estructuras en memoria. En producción: Redis o DB.
intentos_por_usuario = defaultdict(lambda: deque())
intentos_por_ip = defaultdict(lambda: deque())

# BLOQUEOS:
# - usuario: bloqueo permanente -> store boolean True significa bloqueado hasta desbloqueo manual
# - ip: bloqueo temporal -> store timestamp until_when
bloqueados_usuario = {}   # usuario -> True (bloqueo permanente)
bloqueados_ip = {}        # ip -> lockout_until_timestamp

# Patrones de entrada sospechosa
PATRONES_PELIGROSOS = [
    r"(?i)(\bselect\b|\bdrop\b|\bdelete\b|\binsert\b|\bupdate\b|\btruncate\b)",
    r"--|;|/\*|\*/|<script|on\w+\s*=",
]

# Base de usuarios simulada
usuarios = {}

# --------------------------
# Función principal de login (punto de entrada)
# --------------------------
def login(usuario, password, ip):
    ahora = time.time()

    # 1) Verificar bloqueo permanente por usuario
    if bloqueados_usuario.get(usuario):
        registrar_evento("login_bloqueado_usuario",
                         f"Intento de login bloqueado: usuario '{usuario}' está bloqueado permanentemente.",
                         "error",
                         {"user": usuario, "ip": ip})
        registrar_fallo(usuario, ip)
        return False, "⛔ Usuario bloqueado permanentemente. Conecte con su administrador para desbloquear."

    # 2) Verificar bloqueo temporal por IP
    until_ip = bloqueados_ip.get(ip)
    if until_ip and until_ip > ahora:
        registrar_evento("login_bloqueado_ip",
                         f"Intento de login bloqueado: IP '{ip}' está bloqueada hasta {time.ctime(until_ip)}.",
                         "error",
                         {"ip": ip})
        registrar_fallo(usuario, ip)
        return False, f"⛔ IP bloqueada temporalmente hasta {time.ctime(until_ip)}."

    # 3) Validar entrada (inyección/XSS)
    seguro, motivo = entrada_segura(usuario, password)
    if not seguro:
        # Registrar evento con motivo específico
        registrar_evento(
            "entrada_insegura_detectada",
            f"Entrada inválida o potencialmente maliciosa detectada para '{usuario}'. Motivo: {motivo}",
            "warning",
            {"user": usuario, "ip": ip, "reason": motivo}
        )
        registrar_fallo(usuario, ip)
        return False, f"❌ Entrada inválida o potencialmente maliciosa (motivo: {motivo})."

    # 4) Verificar existencia y contraseña
    if usuario not in usuarios:
        registrar_evento("intento_usuario_inexistente",
                         f"Intento de login con usuario inexistente: {usuario}",
                         "warning",
                         {"user": usuario, "ip": ip})
        registrar_fallo(usuario, ip)
        return False, "❌ Credenciales inválidas."

    if not verificar_password(usuarios[usuario], password):
        registrar_evento("password_incorrecta",
                         f"Contraseña incorrecta para {usuario}",
                         "warning",
                         {"user": usuario, "ip": ip})
        registrar_fallo(usuario, ip)
        if bloqueados_usuario.get(usuario):
            return False, "❌ Credenciales inválidas — Usuario bloqueado permanentemente. Conecte con su administrador para desbloquear."
        return False, "❌ Credenciales inválidas."

    # 5) Éxito: limpiar contadores y registrar evento de éxito
    if usuario in intentos_por_usuario:
        del intentos_por_usuario[usuario]
    if ip in intentos_por_ip:
        del intentos_por_ip[ip]

    token = secrets.token_hex(16)
    registrar_evento("login_exitoso", f"Usuario '{usuario}' login exitoso desde {ip}", "info", {"user": usuario, "ip": ip})
    return True, f"✅ Login exitoso. token={token}"

# --------------------------
# Función desbloqueo manual
# --------------------------
def desbloquear_usuario_por_admin(usuario, admin_nombre="admin"):
    """
    Función simulada que representa la intervención manual de un administrador para desbloquear.
    Registra evento de auditoría.
    """
    if usuario in bloqueados_usuario:
        del bloqueados_usuario[usuario]
        if usuario in intentos_por_usuario:
            del intentos_por_usuario[usuario]
        registrar_evento("usuario_desbloqueado",
                         f"Usuario '{usuario}' desbloqueado por {admin_nombre}.",
                         "info",
                         {"user": usuario, "admin": admin_nombre})
        return True
    else:
        registrar_evento("desbloqueo_intento_noop",
                         f"Intento de desbloqueo para '{usuario}' falló: no estaba bloqueado.",
                         "info",
                         {"user": usuario, "admin": admin_nombre})
        return False

# --------------------------
# Funciones de seguridad intermedias
# --------------------------
def registrar_fallo(usuario, ip):
    ahora = time.time()
    # Registro por usuario
    dq_user = intentos_por_usuario[usuario]
    dq_user.append(ahora)
    limpiar_deque(dq_user, VENTANA_TIEMPO)
    registrar_evento("intento_fallido_usuario", f"Intento fallido para usuario {usuario}", "warning", {"user": usuario, "count_window": len(dq_user)})
    if len(dq_user) >= MAX_INTENTOS_USUARIO:
        bloqueados_usuario[usuario] = True
        registrar_evento("usuario_bloqueado_permanente",
                         f"Usuario '{usuario}' bloqueado permanentemente. Conecte con su administrador para desbloquear.",
                         "error",
                         {"user": usuario})
        return

    # Registro por IP
    dq_ip = intentos_por_ip[ip]
    dq_ip.append(ahora)
    limpiar_deque(dq_ip, VENTANA_TIEMPO)
    registrar_evento("intento_fallido_ip", f"Intento fallido desde IP {ip}", "warning", {"ip": ip, "count_window": len(dq_ip)})
    if len(dq_ip) >= MAX_INTENTOS_IP:
        bloqueados_ip[ip] = ahora + IP_LOCKOUT_DURATION
        registrar_evento("ip_bloqueada_temporal",
                         f"IP '{ip}' bloqueada temporalmente hasta {time.ctime(bloqueados_ip[ip])}",
                         "error",
                         {"ip": ip})

def entrada_segura(usuario, password):
    combinado = f"{usuario} {password}"
    # Validación básica username (limitar caracteres)
    if not re.match(r'^[a-zA-Z0-9_.-]{3,32}$', usuario):
        registrar_evento("entrada_inesperada", f"Username con caracteres inválidos: {usuario}", "warning", {"user": usuario})
        return False, "username_unsafe"
    # Password: longitud mínima 
    if not (8 <= len(password) <= 128):
        registrar_evento("entrada_inesperada", f"Password con longitud inválida para user {usuario}", "warning", {"user": usuario})
        return False, "password_length"
    # Buscar patrones de inyección
    for p in PATRONES_PELIGROSOS:
        if re.search(p, combinado):
            registrar_evento("inyeccion_detectada", f"Entrada sospechosa detectada", "warning", {"user": usuario, "input": combinado})
            return False, "suspicious_pattern"

    combinado_lower = combinado.lower()
    cond_or_eq = ('=' in combinado_lower) and (re.search(r'\bor\b', combinado_lower) is not None)
    cond_quoted_eq = re.search(r"(?:'[^']*'|\"[^\"]*\")\s*=\s*(?:'[^']*'|\"[^\"]*\")", combinado)
    cond_numeric_eq = re.search(r"(?<!\w)(?:\d+)\s*=\s*(?:\d+)(?!\w)", combinado)

    if cond_or_eq or cond_quoted_eq or cond_numeric_eq:
        mostrar = combinado[:120] + ("..." if len(combinado) > 120 else "")
        registrar_evento(
            "inyeccion_detectada",
            f"Tautología/igualdad sospechosa detectada en input: {mostrar}",
            "warning",
            {"user": usuario, "reason": "suspicious_pattern_tautology"}
        )
        return False, "suspicious_pattern_tautology"

    return True, None

# --------------------------
# Funciones auxiliares 
# --------------------------
def registrar_evento(tipo, mensaje, severidad="info", meta=None):
    """
    Simula el envío de un evento/log a Datadog.
    meta: dict opcional con datos adicionales (usuario, ip, etc.)
    """
    timestamp = time.strftime("%Y-%m-%d %H:%M:%S")
    meta_str = f" | meta={meta}" if meta else ""
    print(f"[{timestamp}] [{severidad.upper()}] [{tipo}] {mensaje}{meta_str}")

def hash_password(password):
    salt = secrets.token_bytes(16)
    hashed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return (salt, hashed)

def verificar_password(stored, password):
    salt, hashed = stored
    nuevo = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 100_000)
    return hmac.compare_digest(hashed, nuevo)

def limpiar_deque(dq, ventana):
    ahora = time.time()
    while dq and dq[0] < ahora - ventana:
        dq.popleft()

# Inicialización de usuario base
usuarios["alice"] = hash_password("S3guraP4s!")
usuarios['inj_test'] = hash_password("S3guraP4s!")

# --------------------------
# Simulación / pruebas
# --------------------------
if __name__ == "__main__":
    ip_demo = "198.51.100.23"

    print("\n--- Test 1: login correcto ---")
    ok, msg = login("alice", "S3guraP4s!", ip_demo)
    print(msg)

    print("\n--- Test 2: fuerza bruta sobre 'alice' hasta bloqueo permanente ---")
    for i in range(6):
        ok, msg = login("alice", f"wrongpass{i}", ip_demo)
        print(f"Intento {i+1}: {msg}")
        time.sleep(0.1)

    print("\n--- Test 3: intento con usuario bloqueado ---")
    ok, msg = login("alice", "S3guraP4s!", ip_demo)
    print(msg)

    print("\n--- Test 4: administrador desbloquea a 'alice' ---")
    desbloq = desbloquear_usuario_por_admin("alice", admin_nombre="soporte_datadog")
    print("Desbloqueo exitoso:" , desbloq)

    print("\n--- Test 5: login tras desbloqueo ---")
    ok, msg = login("alice", "S3guraP4s!", ip_demo)
    print(msg)

    print("\n--- Test 6: Intentos múltiples desde misma IP para bloqueo de IP ---")
    ip_mal = "203.0.113.77"
    for i in range(12):
        ok, msg = login(f"unknown{i}", "badpass", ip_mal)
        print(f"IP-intento {i+1}: {msg}")
        time.sleep(0.05)


    print("\n--- Test 7: intentos de inyección en password sobre 'inj_test' hasta bloqueo permanente ---")
    ip_inject = "203.0.113.5"
    payloads_injection = [
        "password123", 
        "wrongpass", 
        "admin'; --", 
        "' OR '1'='1", 
        "1; DROP TABLE users;",
        "<script>alert('xss')</script>", 
        "javascript:alert(1)", 
        "<img src=x onerror=alert(1)>",
        "' OR 'x'='x' -- ", 
        '"); alert(1); ("', 
        "/* malicious */ SELECT * FROM users",
    ]

    for idx, pw in enumerate(payloads_injection, 1):
        print(f"\nIntento_inyeccion {idx}: usuario='inj_test' password='{pw[:30] + ('...' if len(pw)>30 else '')}' desde IP {ip_inject}")
        ok, msg = login("inj_test", pw, ip_inject)
        print(f"Resultado: ok={ok} | msg='{msg}'")
        if bloqueados_usuario.get("inj_test"):
            print(f">>> Usuario 'inj_test' bloqueado permanentemente en intento #{idx}.")
            break
        time.sleep(0.1)
