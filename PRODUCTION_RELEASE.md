# 🚀 QubitGuard v3.0 - OPERATIONAL MANIFESTO (MAO Integration)

## Estado del Sistema: Producción Lista
Este documento establece el protocolo obligatorio de desarrollo, validación y mantenimiento para todos los futuros desarrolladores que toquen la lógica central de seguridad o las comunicaciones criptográficas dentro del proyecto. La arquitectura ha sido elevada a un **Meta-Agent Orchestrator (MAO)**.

## 🚨 Protocolo de Desarrollo Obligatorio: Ciclo MAO
Todo cambio, por pequeño que sea, debe pasar por el siguiente ciclo en el entorno de desarrollo antes de ser considerado listo para la rama `main`.

1.  **Definir Objetivo:** Articular un objetivo claro (ej: "Agregar soporte para nuevos parámetros de Argon2id").
2.  **Planificar con MAO:** Ejecutar `maoshell.py` con el objetivo. El orquestador desglosará esto en pasos, identificando automáticamente cualquier dependencia crítica.
3.  **Ejecución y Verificación:** Seguir hasta que los pasos sean exitosos. Si falla en la capa criptográfica (`CryptoGate`), se activa el mecanismo de aprendizaje.
4.  **Aprender (Skill Mining):** El sistema debe generar un `SkillMemory` formal para cada fallo, creando así conocimiento preventivo permanente.

## 🛠️ Código y Estructura Refactorizada
Se recomienda usar la estructura modular del MAO (`source_skills/maoshell.py`) como el punto de control principal en lugar de modificar archivos directamente. Este ORCHESTRATOR es ahora su **única interfaz**.

**Key Improvements:**
*   ✅ **Resiliencia (Adapter Pattern):** Las llamadas a librerías externas están aisladas, previniendo fallos por cambios API.
*   ✅ **Trazabilidad de Costes:** El `ResourceManager` obliga al desarrollador a ser consciente del consumo de tokens y tiempo en cada paso.

## 🚀 Pasos para el Siguiente Desarrollador (Onboarding)
1.  Instalar las dependencias usando la estructura de la clase `MetaAgentOrchestrator`.
2.  **EJECUTAR:** Siempre iniciar con un objetivo claro vía CLI (`python maoshell.py "Mi nuevo objetivo sensible"`).
3.  **DEBUG:** Si falla, revisar el `memory_bank` para entender qué habilidad nueva debe ser *manualmente* codificada y cómo se integra en el flujo de trabajo.

---
***Este documento reemplaza a los viejos READMEs como la fuente de verdad operativa del proyecto.***