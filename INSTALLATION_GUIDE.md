# 🛡️ QubitGuard Development Protocol Update (MAO Integration v1.0)

**ATTENTION:** The development workflow for QubitGuard has evolved from traditional linear scripting to an **Autonomous Meta-Agent Orchestration (MAO)** paradigm. All future changes must pass through the MAO cycle, ensuring that cryptographic rigor and defensive programming are built into the core development loop.

## 📜 1. New Development Philosophy: The Closed Loop

**Old Way:** `run_script.py` $\rightarrow$ Output $\rightarrow$ Reviewer fixes errors manually.
**New Way (MAO):** Goal $\xrightarrow{\text{Planificar}}$ Skills Selected $\xrightarrow{\text{Ejecución/Prueba}}$ Resultado $\xrightarrow{\text{Verifica}}$ Estado Estable.

The MAO system, driven by the `source_skills/maoshell.py`, now manages the entire lifecycle: **Generation $\rightarrow$ Testing $\rightarrow$ Crypto-Verification $\rightarrow$ Memory Update.**

## 🛠️ 2. Integration Points (Where to Intercept)

You must treat the following points as mandatory "skill calls" within any development script that modifies cryptographic logic:

### A. Initialization & Key Management
**Módulo Responsable:** `qubitguard genkeys`
*   **Regla de Oro:** Nunca se debe asumir que las claves existen. Cualquier nuevo *feature* o prueba que toque la gestión de identidades debe empezar por llamar a `qubitguard profiles` y, si es necesario, generar un nuevo par de llaves (`genkeys`).

### B. Data Flow Enforcement (The CryptoGate)
**Módulo Responsable:** `qubitguard encrypt`, `qubitguard decrypt`
*   **Implementación en MAO:** Cuando el MAO detecte la palabra clave 'seguro', 'privado' o 'criptográfico' en el objetivo, automáticamente fuerza las habilidades de cifrado/descifrado.
*   **Acción del Desarrollador:** Si estás escribiendo un módulo que procesa datos sensibles (ej: una nueva API endpoint), tu código **debe** llamar a la función de QubitGuard para *cifrar el dato antes de escribirlo en disco o enviarlo por red*, y usar la gestión de claves (`KeyManager`) del proyecto.

### C. Testing and Verification
**Módulo Responsable:** `qubitguard verify`, `qubitguard inspect`
*   **Nivel de Prueba:** Los tests unitarios (Pytest) no son suficientes. Deben simular el flujo completo: `encrypt -> transmit -> decrypt`.
*   **Regla:** Todo test case que valide la lógica debe terminar con una prueba que verifique que el paquete cifrado (`QGV2`) pasa por **todos los checks de firma y algoritmo**.

## 🚀 3. Revised Development Workflow (Mandatory Steps)

When implementing a feature, follow these steps:

1.  **Define Goal:** Define un objetivo lo más específico posible (ej: "Implementar soporte para el perfil 'paranoid-archive' en el endpoint /user/data").
2.  **Execute MAO Shell:** Ejecuta el motor de orquestación con tu objetivo:
    ```bash
    python source_skills/maoshell.py "Generar código para soportar el perfil paranoid-archive"
    ```
3.  **Analiza la Memoria:** Revisa `memory_bank['failure_trace']` después de cada intento. El MAO no solo reporta un error; **reporta lo que falló en términos criptográficos o lógicos**.
4.  **Corrección Dirigida:** Utiliza el mensaje de memoria (el "Skill Memory") para modificar tu código, asegurándote de corregir la falla raíz (ej: agregar el manejo del perfil `paranoid-archive` que falta).
5.  **Verificación Final:** Antes de hacer commit, ejecuta un test de integración que fuerce el ciclo completo: **Generación $\rightarrow$ Cifrado QubitGuard $\rightarrow$ Envío simulado $\rightarrow$ Verificación $\rightarrow$ Decifrado y Assertión final.**

## 🗑️ Conclusion

El desarrollo en QubitGuard ahora se basa en la *confianza verificada por el sistema*. Si un error es detectado, no es solo una falla de código; es un **Skill Memory** que debe ser añadido para prevenir futuros fallos.