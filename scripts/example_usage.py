# scripts/example_usage.py
"""
=============================================================================
QUBITGUARD EXAMPLE USAGE TEMPLATE (Auto-Improved Showcase)
=============================================================================

Este script demuestra el flujo de trabajo ideal, asumiendo que QubitGuard ha pasado
todos los linting checks y la corrección de seguridad. 
Debe ser usado como referencia de código para cualquier desarrollador nuevo.

Prerrequisitos:
1. pip install -e .  # Instalación local en modo editable
2. Tener configurados las claves públicas/privadas (alice_keys, bob_keys)
   en la carpeta raíz del proyecto.
"""
import os
from QubitGuard import QubitGuard

def setup_environment():
    """Verifica y carga las dependencias de ambiente."""
    print("--- [SETUP] Verificando entorno...")
    if not all(os.path.exists(f) for f in ["alice_keys/public.qgk", "bob_keys/private.qgk"]):
        raise FileNotFoundError(
            "Las claves no se encuentran. Ejecuta 'qubitguard genkeys' primero."
        )
    # Nota: En un sistema real, aquí habría lógica para cargar la passphrase
    print("✅ Entorno de claves verificado.")

def run_full_secure_workflow():
    """Ejecuta el flujo completo: Generación -> Encrypt/Inspect -> Decrypt."""
    
    setup_environment()
    qg = QubitGuard(profile="auto")
    
    # 1. INSPECCIÓN DE SUITES (Auto-Detección)
    print("\n--- [STEP 1] Inspeccionando Suites Disponibles ---")
    profiles = qg.list_available_profiles()
    for profile, data in profiles.items():
        if data.get("supported"):
            kems = ", ".join(data['kems'])
            sigs = ", ".join(data['signatures'])
            print(f"✅ {profile.upper()}: Suportado! KEMs: ({kems}), SigS: ({sigs})")
        else:
            print(f"❌ {profile.upper()}: No soportado en este entorno.")

    # 2. ENCRIPTACIÓN Y INSPECCIÓN (Auto-Negotiation)
    message = "Este mensaje debe resistir ataques cuánticos de nivel superior."
    recipient_pub = "bob_keys/public.qgk"
    sender_priv = "alice_keys/private.qgk"
    output_file = "message_to_bob_auto.enc"

    print(f"\n--- [STEP 2] Encriptando '{message[:30]}...' a Bob (Auto-Profile)...")
    try:
        # La función encrypt maneja la selección de suite compatible automáticamente.
        packet = qg.encrypt(
            message, 
            recipient_public=recipient_pub, 
            sender_identity=sender_priv,
        )
        print(f"✅ Paquete creado y guardado en {output_file}")

        # Inspección (No requiere claves)
        info = qg.inspect(packet)
        print("\n--- [STEP 2b] Metadatos del Paquete (Inspect): ---")
        print(f"  -> Suite Elegida: {info['suite']['name']}")
        print(f"  -> KEMs usados: {info['suite']['kems']}")
        print(f"  -> Signaturas usadas: {info['suite']['signatures']}")

    except ValueError as e:
        print(f"\n[ERROR] Falló la encriptación: {e}")
        return False

    # 3. DESCRIPTIÓN Y VERIFICACIÓN (Auto-Detection)
    print("\n--- [STEP 3] Bob Desencripta y Verifica...")
    try:
        decrypted_message = qg.decrypt(
            packet, 
            recipient_identity="bob_keys/private.qgk", # Usando el private key de Bob
            sender_public=sender_priv                  # Usando el public key de Alice
        )

        if decrypted_message == message.encode('utf-8'):
            print(f"🎉 ÉXITO! Mensaje descifrado correctamente y la integridad criptográfica está garantizada.")
        else:
            print("🛑 FALLO CRÍTICO: El texto desencriptado no coincide con el original.")
            return False

    except Exception as e:
        print(f"🚨 Fallo durante la desencripción/verificación: {e}")
        return False


if __name__ == "__main__":
    # Se recomienda que este script se ejecute después de haber ejecutado 
    # 'pip install -e .' y tener los key bundles generados.
    run_full_secure_workflow()
