# OWASP Top 10:2025 — A10:2025 (Mishandling of Exceptional Conditions) en Angular

Repositorio educativo y de laboratorio AppSec diseñado para demostrar el impacto de un manejo inseguro de excepciones (**OWASP A10:2025**) en aplicaciones Angular (TypeScript), su detección estática temprana con **SonarQube for IDE** y **SonarQube Server/Cloud**, y su remediación bajo principios de **SSDLC** y **Fail-Safe (Fail-Closed)**.

---

## Estructura del Repositorio

```text
proyecto_Seguridad_informatica/
├── README.md
├── proyecto-vulnerable/            # Aplicación Angular con vulnerabilidades intencionales A10:2025
│   ├── sonar-project.properties
│   ├── README.md
│   └── src/
└── proyecto-seguro/                # Aplicación Angular corregida con SSDLC y Fail-Safe
    ├── sonar-project.properties
    ├── README.md
    └── src/
```

---

## Matriz Comparativa de Seguridad (A10:2025)

| Categoría / CWE | `proyecto-vulnerable` | `proyecto-seguro` |
| --- | --- | --- |
| **CWE-209** (Exposición de información en errores) | Expone `error.stack`, `error.message`, cadena de conexión PostgreSQL, ruta interna y consulta SQL en UI y `console.log(error)`. | `ErrorHandlerService` + `AppError` muestran solo un mensaje genérico y un `correlationId`; la auditoría interna redacta patrones sensibles. |
| **CWE-390** (Bloque `catch` vacío / Ignorar errores) | `verifySessionIntegrity()` y `recordAuditEvent()` usan `catch (e) { }` silencioso y continúan el flujo normal. | Todos los `catch (error: unknown)` registran eventos estructurados en `AuditLoggerService` e invalidan la sesión ante fallos de integridad. |
| **CWE-636** (Fail-Open vs. Fail-Closed) | `validateAccess(token)` retorna `true` en el bloque `catch`, otorgando acceso administrativo si falla el servicio de autenticación. | `validateAccess(token)` implementa **Fail-Closed**: retorna `false` ante cualquier excepción o token inválido. |
| **Tipado de excepciones** | Uso extendido de `catch (error: any)` y propiedades sin tipar (`session: any`, `exposedInternalDetails: any`). | `strict: true` y `useUnknownInCatchVariables: true` en `tsconfig.json`; manejo tipado con `unknown` y guards `instanceof AppError`. |

---

## Requisitos Previos

- **Node.js** >= 20 LTS (probado con Node 24)
- **npm** >= 10
- **SonarQube Server** (ej. Docker local en `http://localhost:9000`) y **SonarScanner CLI** (o extensión **SonarQube for IDE** en VS Code / IntelliJ)

---

## Cómo Ejecutar las Aplicaciones

Cada proyecto corre por defecto en el puerto **`4200`** mediante `ng serve`:

### 1. Ejecutar el entorno vulnerable
```bash
cd proyecto-vulnerable
npm install
npm start
# Disponible en http://localhost:4200
```

### 2. Ejecutar el entorno seguro
```bash
cd proyecto-seguro
npm install
npm start
# Disponible en http://localhost:4200 (o usa --port 4201 si ejecutas ambos a la vez)
```

---

## Escaneo con SonarQube y SonarQube for IDE

### Análisis en el Editor (Shift-Left con SonarQube for IDE)
1. Abre la carpeta raíz o cada subproyecto en VS Code / IDE con la extensión **SonarQube for IDE** (antes SonarLint) instalada.
2. Abre `proyecto-vulnerable/src/app/services/auth.service.ts` y `proyecto-vulnerable/src/app/components/login/login.component.ts` para visualizar en tiempo real las alertas sobre bloques `catch` vacíos, uso de `any`, exposición de credenciales simuladas y registro de errores en consola.
3. Compáralo abriendo `proyecto-seguro/src/app/services/auth.service.ts` y `proyecto-seguro/src/app/services/error-handler.service.ts`.

### Escaneo con SonarScanner CLI

En `proyecto-vulnerable/`:
```bash
cd proyecto-vulnerable
sonar-scanner -Dsonar.host.url=http://localhost:9000 -Dsonar.token=<TU_TOKEN>
```

En `proyecto-seguro/`:
```bash
cd proyecto-seguro
sonar-scanner -Dsonar.host.url=http://localhost:9000 -Dsonar.token=<TU_TOKEN>
```
