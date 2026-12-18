# Proyecto Seguro — Remediación OWASP A10:2025 (SSDLC & Fail-Safe)

Aplicación Angular equivalente al portal **Banco Core**, diseñada bajo prácticas de **SSDLC** y principio **Fail-Safe (Fail-Closed)** para erradicar las debilidades de manejo de excepciones de **OWASP Top 10:2025 - A10:2025**.

## Controles Implementados

1. **Tipado estricto y manejo de excepciones con `unknown` (`tsconfig.json`)**
   - Activado `"strict": true` y `"useUnknownInCatchVariables": true`.
   - Todas las capturas utilizan `catch (error: unknown)` con verificación explícita (`instanceof AppError`, `instanceof Error`).
2. **Sanitización de errores y cero fuga de internos (Remediación CWE-209)**
   - **Archivos:** `src/app/models/app-error.model.ts`, `src/app/services/error-handler.service.ts`, `src/app/app.config.ts`
   - `ErrorHandlerService` implementa `ErrorHandler` global de Angular y transforma toda excepción en `SafeUserError` con mensaje genérico y `correlationId` único, sin exponer stack traces, SQL, rutas ni credenciales.
3. **Eliminación de bloques `catch` vacíos (Remediación CWE-390)**
   - **Archivos:** `src/app/services/auth.service.ts` (`verifySessionIntegrity`), `src/app/services/audit-logger.service.ts`
   - Toda excepción de integridad o parseo se captura, se audita de forma estructurada (con redacción automática de patrones sensibles) e invalida la sesión de inmediato.
4. **Fallo Seguro / Fail-Closed (Remediación CWE-636)**
   - **Archivo:** `src/app/services/auth.service.ts` (`validateAccess`)
   - Ante caída del servicio de identidad, token ausente o formato inválido, `validateAccess` siempre retorna `false` y registra el evento `AUTHZ_FAIL_CLOSED`.

## Ejecución y Pruebas Unitarias

```bash
npm install
npm start        # http://localhost:4200
npm run build    # Compilación de producción
npm test -- --watch=false
```

## Análisis con SonarQube

La configuración está definida en `sonar-project.properties` (`sonar.projectKey=owasp-a10-seguro`):

```bash
sonar-scanner -Dsonar.host.url=http://localhost:9000 -Dsonar.token=<TU_TOKEN>
```
