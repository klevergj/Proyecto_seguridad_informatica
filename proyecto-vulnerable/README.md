# Proyecto Vulnerable — OWASP Top 10:2025 (A10:2025)

> **Advertencia:** Esta aplicación contiene vulnerabilidades intencionales con fines estrictamente educativos y de pruebas SAST con SonarQube. No utilizar en producción.

## Vulnerabilidades Implementadas

1. **Exposición de información sensible en errores (CWE-209)**
   - **Archivos:** `src/app/services/auth.service.ts`, `src/app/components/login/login.component.ts`
   - **Fallo:** Al capturar excepciones (`catch (error: any)`), se imprime el error completo con `console.log(error)` y se renderizan en la interfaz `error.message`, `error.stack`, cadena de conexión PostgreSQL, ruta interna del servidor y consulta SQL.
2. **Bloques `catch` vacíos / Ignorar excepciones (CWE-390)**
   - **Archivos:** `src/app/services/auth.service.ts` (`verifySessionIntegrity`, `recordAuditEvent`), `src/app/components/login/login.component.ts` (`simulateAuthServiceOutage`)
   - **Fallo:** Los bloques `catch (e) { }` silencian excepciones críticas sin registrar ni interrumpir el flujo.
3. **Fallo Abierto / Fail-Open (CWE-636)**
   - **Archivo:** `src/app/services/auth.service.ts` (`validateAccess`)
   - **Fallo:** Ante errores de formato o caída del servicio de autenticación, el bloque `catch` ejecuta `return true;`, desbloqueando el panel administrativo sin autorización válida.
4. **Uso inseguro de `any` en excepciones y estado**
   - **Archivos:** `auth.service.ts`, `login.component.ts`
   - **Fallo:** Variables de sesión, errores capturados y metadatos declarados como `any` sin validación de tipo.

## Ejecución y Simulación en UI

```bash
npm install
npm start
```

Abre `http://localhost:4200` y utiliza los botones del panel **Simulador de Fallos A10:2025**:
- **Simular Error de Base de Datos (Fuga de Stack Trace)**
- **Simular Caída del Servicio de Auth (Fail-Open / Acceso Indebido)**

## Análisis con SonarQube

La configuración está definida en `sonar-project.properties` (`sonar.projectKey=owasp-a10-vulnerable`):

```bash
sonar-scanner -Dsonar.host.url=http://localhost:9000 -Dsonar.token=<TU_TOKEN>
```
