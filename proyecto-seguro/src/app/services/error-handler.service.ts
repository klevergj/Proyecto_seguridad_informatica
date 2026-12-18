import { ErrorHandler, Injectable } from '@angular/core';
import { AppError, SafeUserError } from '../models/app-error.model';
import { AuditLoggerService } from './audit-logger.service';

@Injectable({
  providedIn: 'root',
})
export class ErrorHandlerService implements ErrorHandler {
  constructor(private readonly auditLogger: AuditLoggerService) {}

  handleError(error: unknown): void {
    this.toSafeUserError(error, 'GLOBAL_ANGULAR_ERROR');
  }

  /**
   * Convierte cualquier excepción (tipada como unknown) en un mensaje seguro
   * sin exponer stack traces, SQL, rutas ni credenciales (remediación CWE-209).
   */
  toSafeUserError(error: unknown, context = 'APPLICATION_OPERATION'): SafeUserError {
    if (error instanceof AppError) {
      this.auditLogger.recordError(
        context,
        `Operación fallida [${error.code}] sin exposición al cliente.`,
        error.code,
        error.correlationId,
      );

      return {
        code: error.code,
        correlationId: error.correlationId,
        publicMessage: error.publicMessage,
        timestamp: new Date().toISOString(),
      };
    }

    const fallbackError = new AppError(
      'UNEXPECTED_ERROR',
      'Ocurrió un incidente técnico inesperado. Por seguridad la operación fue detenida.',
      error instanceof Error ? error.name : 'UnknownError',
      500,
    );

    this.auditLogger.recordError(
      context,
      'Excepción no controlada interceptada y sanitizada.',
      fallbackError.code,
      fallbackError.correlationId,
    );

    return {
      code: fallbackError.code,
      correlationId: fallbackError.correlationId,
      publicMessage: fallbackError.publicMessage,
      timestamp: new Date().toISOString(),
    };
  }
}
